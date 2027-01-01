//
//  VMRuntime.swift
//  VirtualMaschine
//

import Foundation
import Observation
import Virtualization
import Darwin

enum VMRuntimeState: Equatable {
    case stopped
    case starting
    case running
    case paused
    case pausing
    case resuming
    case stopping
    case error

    var displayName: String {
        switch self {
        case .stopped: return "Stopped"
        case .starting: return "Starting"
        case .running: return "Running"
        case .paused: return "Paused"
        case .pausing: return "Pausing"
        case .resuming: return "Resuming"
        case .stopping: return "Stopping"
        case .error: return "Error"
        }
    }

    var isActive: Bool {
        switch self {
        case .stopped, .error:
            return false
        case .starting, .running, .paused, .pausing, .resuming, .stopping:
            return true
        }
    }
}

nonisolated enum QEMURuntimeError: LocalizedError {
    case exited(status: Int32, message: String)
    case crashed(signal: Int32, message: String)
    case guestPanicked
    case alreadyRunning(pid_t)

    var errorDescription: String? {
        switch self {
        case .exited(let status, let message):
            if message.isEmpty {
                return "QEMU exited with status \(status)."
            }
            return "QEMU exited with status \(status): \(message)"
        case .crashed(let signal, let message):
            if message.isEmpty {
                return "QEMU was terminated by signal \(signal)."
            }
            return "QEMU was terminated by signal \(signal): \(message)"
        case .guestPanicked:
            return "The guest reported a kernel panic."
        case .alreadyRunning(let pid):
            return "QEMU is already running for this virtual machine (process \(pid)). Quit it before starting again."
        }
    }
}

/// Owns the running virtual machine for one configuration.
///
/// Apple Virtualization guests run in-process via `VZVirtualMachine`; QEMU guests
/// run as a child process controlled through its QMP Unix socket.
@MainActor
@Observable
final class VMRuntime: NSObject, VZVirtualMachineDelegate {
    var configuration: VMConfiguration
    let directoryURL: URL

    private(set) var state: VMRuntimeState = .stopped
    private(set) var errorMessage: String?
    private(set) var consoleSession: ConsoleSession?
    private(set) var virtualMachine: VZVirtualMachine?

    /// Number of running `qemu-img` operations on the disks; the machine cannot start meanwhile.
    private(set) var diskOperationCount = 0

    @ObservationIgnored private var stopTimeoutTask: Task<Void, Never>?
    /// Changes on every start and stop, so that pending asynchronous work can detect it is stale.
    @ObservationIgnored private var generation = 0

    // Apple Virtualization state.
    @ObservationIgnored private var isStartingMachine = false
    @ObservationIgnored private var stopRequestedWhileStarting = false
    @ObservationIgnored private var isolatedPorts: [(portID: UUID, networkID: UUID)] = []

    // QEMU child process state.
    @ObservationIgnored private var qemuProcess: Process?
    @ObservationIgnored private var qemuQMP: QMPClient?
    @ObservationIgnored private var qemuLogHandle: FileHandle?
    @ObservationIgnored private var qemuForceStopTask: Task<Void, Never>?
    @ObservationIgnored private var qemuSerialSocketPath: String?
    /// Why the app itself is stopping QEMU after a failed start.
    @ObservationIgnored private var qemuFailure: Error?
    @ObservationIgnored private var qemuGuestShutDown = false
    @ObservationIgnored private var qemuGuestPanicked = false

    init(configuration: VMConfiguration, directoryURL: URL) {
        self.configuration = configuration
        self.directoryURL = directoryURL
        super.init()
    }

    var canStart: Bool {
        (state == .stopped || state == .error) && diskOperationCount == 0
    }

    var canPause: Bool {
        state == .running
    }

    var canResume: Bool {
        state == .paused
    }

    var canRequestStop: Bool {
        state == .running || state == .paused
    }

    var canForceStop: Bool {
        state.isActive
    }

    /// Runs a `qemu-img` operation on this machine's disks while blocking `start()`.
    func performDiskOperation(_ operation: () async throws -> Void) async throws {
        diskOperationCount += 1
        defer { diskOperationCount -= 1 }
        try await operation()
    }

    func clearError() {
        if state == .error {
            state = .stopped
        }
        errorMessage = nil
    }

    func start() {
        guard canStart else { return }

        errorMessage = nil
        state = .starting
        generation += 1

        if configuration.isQEMU {
            startQEMU()
        } else {
            startVirtualization()
        }
    }

    func pause() {
        guard state == .running else { return }
        if configuration.isQEMU {
            pauseQEMU()
        } else {
            pauseVirtualization()
        }
    }

    func resume() {
        guard state == .paused else { return }
        if configuration.isQEMU {
            resumeQEMU()
        } else {
            resumeVirtualization()
        }
    }

    /// Asks the guest operating system to shut down gracefully, falling back to a forced stop.
    func requestShutdown() {
        guard canRequestStop else { return }
        if configuration.isQEMU {
            requestShutdownQEMU()
        } else {
            requestShutdownVirtualization()
        }
    }

    func forceStop() {
        stopTimeoutTask?.cancel()
        stopTimeoutTask = nil

        if configuration.isQEMU || qemuProcess != nil {
            forceStopQEMU()
        } else {
            forceStopVirtualization()
        }
    }

    private func finishStop(error: Error?) {
        generation += 1
        isStartingMachine = false
        stopRequestedWhileStarting = false
        stopTimeoutTask?.cancel()
        stopTimeoutTask = nil
        qemuForceStopTask?.cancel()
        qemuForceStopTask = nil

        consoleSession?.close()
        consoleSession = nil

        if let qmp = qemuQMP {
            qmp.close()
            qemuQMP = nil
        }
        if let logHandle = qemuLogHandle {
            try? logHandle.close()
            qemuLogHandle = nil
        }
        if let serialSocketPath = qemuSerialSocketPath {
            try? FileManager.default.removeItem(atPath: serialSocketPath)
            qemuSerialSocketPath = nil
        }
        qemuProcess = nil
        qemuFailure = nil
        qemuGuestShutDown = false
        qemuGuestPanicked = false

        for port in isolatedPorts {
            IsolatedNetworkManager.shared.removePort(port.portID, networkID: port.networkID)
        }
        isolatedPorts = []

        if let machine = virtualMachine {
            machine.delegate = nil
            virtualMachine = nil
        }

        if let error {
            errorMessage = error.localizedDescription
            state = .error
        } else if state != .error {
            state = .stopped
        }
    }

    // MARK: - Apple Virtualization

    private func startVirtualization() {
        guard configuration.networks.contains(where: { $0.mode.usesVMNetd }) else {
            launchVirtualization(vmnetdHandles: [:])
            return
        }

        // vmnetd may be slow or hung; do not block the main actor while attaching.
        let generation = generation
        let configuration = configuration
        Task { @MainActor [weak self] in
            do {
                let handles = try await VZConfigurationBuilder.attachVMNetdInterfaces(for: configuration)
                guard let self, self.generation == generation else { return }
                self.launchVirtualization(vmnetdHandles: handles)
            } catch {
                guard let self, self.generation == generation else { return }
                self.finishStop(error: error)
            }
        }
    }

    private func launchVirtualization(vmnetdHandles: [Int: FileHandle]) {
        var session: ConsoleSession?
        do {
            if configuration.console.isEnabled {
                session = ConsoleSession()
            }

            let vzConfiguration = try VZConfigurationBuilder.makeConfiguration(
                for: configuration,
                directory: directoryURL,
                consoleAttachment: session?.attachment,
                vmnetdHandles: vmnetdHandles,
                onIsolatedPort: { isolatedPorts.append((portID: $0, networkID: $1)) }
            )

            let machine = VZVirtualMachine(configuration: vzConfiguration)
            machine.delegate = self
            virtualMachine = machine
            consoleSession = session
            isStartingMachine = true

            Task { @MainActor [weak self, weak machine] in
                guard let self, let machine else { return }
                do {
                    try await machine.start()
                    guard self.virtualMachine === machine else { return }
                    self.isStartingMachine = false
                    if self.stopRequestedWhileStarting {
                        self.forceStopVirtualization()
                    } else if self.state == .starting {
                        self.state = .running
                    }
                } catch {
                    guard self.virtualMachine === machine else { return }
                    self.finishStop(error: self.stopRequestedWhileStarting ? nil : error)
                }
            }
        } catch {
            session?.close()
            finishStop(error: error)
        }
    }

    private func pauseVirtualization() {
        guard let machine = virtualMachine else { return }

        state = .pausing
        Task { @MainActor [weak self, weak machine] in
            guard let self, let machine else { return }
            do {
                try await machine.pause()
                guard self.virtualMachine === machine else { return }
                if self.state == .pausing {
                    self.state = .paused
                }
            } catch {
                guard self.virtualMachine === machine else { return }
                self.errorMessage = error.localizedDescription
                if self.state == .pausing {
                    self.state = .running
                }
            }
        }
    }

    private func resumeVirtualization() {
        guard let machine = virtualMachine else { return }

        state = .resuming
        Task { @MainActor [weak self, weak machine] in
            guard let self, let machine else { return }
            do {
                try await machine.resume()
                guard self.virtualMachine === machine else { return }
                if self.state == .resuming {
                    self.state = .running
                }
            } catch {
                guard self.virtualMachine === machine else { return }
                self.errorMessage = error.localizedDescription
                if self.state == .resuming {
                    self.state = .paused
                }
            }
        }
    }

    private func requestShutdownVirtualization() {
        guard let machine = virtualMachine else { return }

        guard machine.canRequestStop else {
            forceStopVirtualization()
            return
        }

        do {
            try machine.requestStop()
            state = .stopping

            stopTimeoutTask?.cancel()
            stopTimeoutTask = Task { @MainActor [weak self] in
                try? await Task.sleep(for: .seconds(60))
                guard let self, !Task.isCancelled, self.state == .stopping else { return }
                self.forceStop()
            }
        } catch {
            errorMessage = error.localizedDescription
            forceStopVirtualization()
        }
    }

    private func forceStopVirtualization() {
        guard let machine = virtualMachine, state != .stopped else {
            finishStop(error: nil)
            return
        }

        guard machine.canStop else {
            if isStartingMachine {
                // Releasing a machine whose start is in flight is not safe; stop it afterwards.
                stopRequestedWhileStarting = true
                state = .stopping
            } else {
                finishStop(error: nil)
            }
            return
        }

        state = .stopping
        let generation = generation
        machine.stop { [weak self] error in
            Task { @MainActor [weak self] in
                guard let self, self.generation == generation else { return }
                self.finishStop(error: error)
            }
        }
    }

    // MARK: - QEMU

    private func startQEMU() {
        guard let stale = QEMUProcessSupervisor.runningProcess(in: directoryURL) else {
            launchQEMU()
            return
        }
        // Never stop a QEMU that another running app instance still supervises.
        guard stale.isOrphaned else {
            finishStop(error: QEMURuntimeError.alreadyRunning(stale.pid))
            return
        }

        let generation = generation
        let directory = directoryURL
        Task { @MainActor [weak self] in
            let ended = await QEMUProcessSupervisor.terminate(stale, in: directory)
            guard let self, self.generation == generation else { return }
            if ended {
                self.launchQEMU()
            } else {
                self.finishStop(error: QEMURuntimeError.alreadyRunning(stale.pid))
            }
        }
    }

    private func launchQEMU() {
        var session: ConsoleSession?
        do {
            // Ensure isolated network listeners exist before QEMU validates/connects socket paths.
            for network in configuration.networks where network.mode == .isolated {
                guard let networkID = network.isolatedNetworkID else {
                    throw QEMUCommandBuilderError.isolatedNetworkMissing
                }
                try IsolatedNetworkManager.shared.runtime(for: networkID).ensureQEMUSocket()
            }

            let installation = try QEMUInstallation.locate(for: configuration.qemu.architecture)
            if configuration.qemu.architecture == .x86_64 {
                // Existing virtual machines get their variable store on first start.
                try QEMUImageTools.ensureFirmwareVariableStore(
                    for: configuration,
                    directory: directoryURL,
                    installation: installation
                )
            }
            let plan = try QEMUCommandBuilder.makeLaunchPlan(
                for: configuration,
                directory: directoryURL,
                installation: installation
            )

            try? FileManager.default.removeItem(atPath: plan.qmpSocketPath)
            try? FileManager.default.removeItem(atPath: plan.serialSocketPath)

            let logURL = plan.logURL
            rotateLogIfNeeded(logURL)
            if !FileManager.default.fileExists(atPath: logURL.path) {
                FileManager.default.createFile(atPath: logURL.path, contents: nil)
            }
            let logHandle = try FileHandle(forWritingTo: logURL)
            logHandle.seekToEndOfFile()

            let serialSession = ConsoleSession(socketPath: plan.serialSocketPath)
            session = serialSession
            qemuSerialSocketPath = plan.serialSocketPath

            let process = Process()
            process.executableURL = plan.executableURL
            process.arguments = plan.arguments
            process.currentDirectoryURL = directoryURL
            process.standardInput = FileHandle.nullDevice
            process.standardOutput = logHandle
            process.standardError = logHandle

            let qmp = QMPClient()
            qmp.onEvent = { [weak self, weak process] name, data in
                guard let self, let process, self.qemuProcess === process else { return }
                self.handleQMPEvent(name, data: data)
            }

            process.terminationHandler = { [weak self] finishedProcess in
                Task { @MainActor [weak self] in
                    self?.handleQEMUExit(process: finishedProcess)
                }
            }

            qemuProcess = process
            qemuQMP = qmp
            qemuLogHandle = logHandle
            consoleSession = serialSession

            try process.run()

            Task { @MainActor [weak self] in
                do {
                    try await qmp.connect(to: plan.qmpSocketPath)
                    guard let self, self.qemuProcess === process else { return }
                    if self.state == .starting {
                        self.state = .running
                    }
                } catch {
                    // A force stop in progress takes care of the process itself.
                    guard let self, self.qemuProcess === process, self.state == .starting else { return }
                    self.qemuFailure = error
                    if process.isRunning {
                        // Stays in `.stopping` until the process has really exited.
                        self.forceStopQEMU()
                    } else {
                        self.handleQEMUExit(process: process)
                    }
                }
            }
        } catch {
            session?.close()
            finishStop(error: error)
        }
    }

    private func handleQMPEvent(_ name: String, data: [String: Any]) {
        switch name {
        case "STOP":
            if [.starting, .running, .pausing, .resuming].contains(state) {
                state = .paused
            } else if state == .stopping && qemuGuestShutDown && qemuForceStopTask == nil {
                // With `-no-shutdown` QEMU stays alive, halted, after the guest powered off.
                stopTimeoutTask?.cancel()
                state = .paused
            }
        case "RESUME":
            if state == .paused || state == .resuming {
                state = .running
            }
        case "RESET":
            // The guest rebooted instead of powering off.
            if state == .stopping && qemuForceStopTask == nil {
                stopTimeoutTask?.cancel()
                state = .running
            }
        case "SHUTDOWN":
            if data["guest"] as? Bool == true {
                qemuGuestShutDown = true
                if state == .running || state == .paused {
                    state = .stopping
                }
            }
        case "GUEST_PANICKED":
            qemuGuestPanicked = true
            errorMessage = QEMURuntimeError.guestPanicked.errorDescription
        default:
            break
        }
    }

    private func pauseQEMU() {
        guard let qmp = qemuQMP else { return }
        guard let process = qemuProcess else { return }

        state = .pausing
        Task { @MainActor [weak self] in
            do {
                _ = try await qmp.execute("stop")
                guard let self, self.qemuProcess === process else { return }
                if self.state == .pausing {
                    self.state = .paused
                }
            } catch {
                guard let self, self.qemuProcess === process else { return }
                self.errorMessage = error.localizedDescription
                if self.state == .pausing {
                    self.state = .running
                }
            }
        }
    }

    private func resumeQEMU() {
        guard let qmp = qemuQMP else { return }
        guard let process = qemuProcess else { return }

        state = .resuming
        Task { @MainActor [weak self] in
            do {
                _ = try await qmp.execute("cont")
                guard let self, self.qemuProcess === process else { return }
                if self.state == .resuming {
                    self.state = .running
                }
            } catch {
                guard let self, self.qemuProcess === process else { return }
                self.errorMessage = error.localizedDescription
                if self.state == .resuming {
                    self.state = .paused
                }
            }
        }
    }

    private func requestShutdownQEMU() {
        guard let qmp = qemuQMP, let process = qemuProcess else { return }

        state = .stopping

        stopTimeoutTask?.cancel()
        stopTimeoutTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(60))
            guard let self, !Task.isCancelled, self.state == .stopping else { return }
            self.forceStop()
        }

        Task { @MainActor [weak self] in
            do {
                _ = try await qmp.execute("system_powerdown")
            } catch {
                guard let self, self.qemuProcess === process, self.state == .stopping else { return }
                self.forceStop()
            }
        }
    }

    private func forceStopQEMU() {
        guard let process = qemuProcess else {
            finishStop(error: nil)
            return
        }

        state = .stopping
        // Repeated requests must not postpone the escalation.
        guard qemuForceStopTask == nil else { return }

        if let qmp = qemuQMP, qmp.isConnected {
            Task { @MainActor in
                _ = try? await qmp.execute("quit")
            }
        } else if process.isRunning {
            process.terminate()
        }

        // Timer driven, so a hung QEMU that never answers `quit` is still killed.
        qemuForceStopTask = Task { @MainActor in
            try? await Task.sleep(for: .seconds(2))
            guard !Task.isCancelled, process.isRunning else { return }
            process.terminate()

            try? await Task.sleep(for: .seconds(2))
            guard !Task.isCancelled, process.isRunning else { return }
            kill(process.processIdentifier, SIGKILL)
        }
    }

    /// Kills the child process immediately; only for app termination.
    func killQEMUProcess() {
        if let process = qemuProcess, process.isRunning {
            kill(process.processIdentifier, SIGKILL)
        }
    }

    private func handleQEMUExit(process: Process) {
        guard let current = qemuProcess, current === process else { return }

        let wasStopping = state == .stopping
        var exitError: Error?
        if !process.isRunning {
            let status = process.terminationStatus
            if process.terminationReason == .uncaughtSignal {
                if !wasStopping {
                    exitError = QEMURuntimeError.crashed(signal: status, message: qemuLogTail())
                }
            } else if status != 0 && (!wasStopping || qemuFailure != nil) {
                // After a failed start, QEMU's own error says more than the connection error.
                exitError = QEMURuntimeError.exited(status: status, message: qemuLogTail())
            }
        }
        if exitError == nil && qemuGuestPanicked {
            exitError = QEMURuntimeError.guestPanicked
        }

        finishStop(error: exitError ?? qemuFailure)
    }

    private func rotateLogIfNeeded(_ logURL: URL) {
        let attributes = try? FileManager.default.attributesOfItem(atPath: logURL.path)
        guard let size = attributes?[.size] as? Int, size > 10 * 1024 * 1024 else { return }
        let previous = logURL.appendingPathExtension("1")
        try? FileManager.default.removeItem(at: previous)
        try? FileManager.default.moveItem(at: logURL, to: previous)
    }

    private func qemuLogTail(maxBytes: Int = 800) -> String {
        let logURL = directoryURL.appending(path: "qemu.log")
        guard let handle = try? FileHandle(forReadingFrom: logURL) else { return "" }
        defer { try? handle.close() }
        guard let end = try? handle.seekToEnd(),
              (try? handle.seek(toOffset: end - min(end, UInt64(maxBytes)))) != nil,
              let data = try? handle.readToEnd() else { return "" }
        let text = String(decoding: data, as: UTF8.self)
        let lines = text
            .split(whereSeparator: { $0 == "\n" || $0 == "\r\n" })
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        return lines.suffix(3).joined(separator: " ")
    }

    // MARK: - VZVirtualMachineDelegate

    nonisolated func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        let machine = ObjectIdentifier(virtualMachine)
        Task { @MainActor [weak self] in
            guard let self, self.isCurrent(machine) else { return }
            self.finishStop(error: nil)
        }
    }

    nonisolated func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        let machine = ObjectIdentifier(virtualMachine)
        Task { @MainActor [weak self] in
            guard let self, self.isCurrent(machine) else { return }
            self.finishStop(error: error)
        }
    }

    nonisolated func virtualMachine(
        _ virtualMachine: VZVirtualMachine,
        networkDevice: VZNetworkDevice,
        attachmentWasDisconnectedWithError error: Error
    ) {
        let machine = ObjectIdentifier(virtualMachine)
        Task { @MainActor [weak self] in
            guard let self, self.isCurrent(machine) else { return }
            self.errorMessage = error.localizedDescription
        }
    }

    private func isCurrent(_ machine: ObjectIdentifier) -> Bool {
        virtualMachine.map(ObjectIdentifier.init) == machine
    }
}
