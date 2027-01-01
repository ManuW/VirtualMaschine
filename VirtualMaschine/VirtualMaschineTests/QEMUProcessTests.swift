//
//  QEMUProcessTests.swift
//  VirtualMaschineTests
//

import Darwin
import Foundation
import Testing
@testable import VirtualMaschine

/// Tests with real processes; the QEMU ones return early when QEMU is not installed.
@Suite(.serialized)
@MainActor
struct QEMUProcessTests {
    private func makeDirectory() throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appending(path: "QEMUProcessTests-\(UUID().uuidString)", directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    private func waitUntil(timeout: TimeInterval = 15, _ condition: () -> Bool) async -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if condition() { return true }
            try? await Task.sleep(for: .milliseconds(100))
        }
        return condition()
    }

    @Test func ignoresAPidfileNamingAnotherProgram() throws {
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        try "\(getpid())\n".write(to: QEMUProcessSupervisor.pidFileURL(in: directory), atomically: true, encoding: .utf8)
        #expect(QEMUProcessSupervisor.runningProcess(in: directory) == nil)
    }

    @Test func stopsAnOrphanedQEMU() async throws {
        guard let installation = try? QEMUInstallation.locate(for: .arm64) else { return }
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }

        // `-daemonize` re-parents QEMU to launchd, like a crashed app would.
        let start = try await QEMUImageTools.runProcess(
            executable: installation.binaryURL,
            arguments: ["-machine", "virt", "-display", "none", "-S", "-monitor", "none",
                        "-daemonize", "-pidfile", QEMUProcessSupervisor.pidFileURL(in: directory).path]
        )
        try #require(start.status == 0, "\(start.stderr)")

        let running = try #require(QEMUProcessSupervisor.runningProcess(in: directory))
        #expect(running.isOrphaned)

        // The same process is not the QEMU of another folder.
        let other = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: other) }
        try "\(running.pid)\n".write(to: QEMUProcessSupervisor.pidFileURL(in: other), atomically: true, encoding: .utf8)
        #expect(QEMUProcessSupervisor.runningProcess(in: other) == nil)

        let ended = await QEMUProcessSupervisor.terminate(running, in: directory)
        #expect(ended)
        #expect(await waitUntil(timeout: 5) { kill(running.pid, 0) != 0 })
        #expect(QEMUProcessSupervisor.runningProcess(in: directory) == nil)
    }

    @Test func forceStopKillsAHungQEMU() async throws {
        guard let installation = try? QEMUInstallation.locate(for: .arm64),
              let vars = installation.firmwareURL(named: "edk2-aarch64-vars.fd") else { return }
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        try FileManager.default.copyItem(at: vars, to: directory.appending(path: "efi-vars.fd"))
        let create = try await QEMUImageTools.runProcess(
            executable: installation.qemuImgURL,
            arguments: ["create", "-f", "qcow2", directory.appending(path: "disk.qcow2").path, "64M"]
        )
        try #require(create.status == 0)

        let configuration = VMConfiguration(
            name: "Hung, a=b",
            engine: .qemu,
            qemu: QEMUConfiguration(architecture: .arm64, displayMode: .headless, disks: [QEMUDisk(fileName: "disk.qcow2")]),
            cpuCount: 1,
            memoryBytes: 256 * 1024 * 1024,
            diskSizeBytes: 64 * 1024 * 1024,
            networks: []
        )
        let runtime = VMRuntime(configuration: configuration, directoryURL: directory)
        runtime.start()
        let started = await waitUntil { runtime.state == .running }
        try #require(started, "\(runtime.errorMessage ?? "no error")")

        let running = try #require(QEMUProcessSupervisor.runningProcess(in: directory))
        #expect(!running.isOrphaned)
        kill(running.pid, SIGSTOP) // Open socket, no answers.

        runtime.forceStop()
        let stopped = await waitUntil(timeout: 10) { !runtime.state.isActive }
        #expect(stopped)
        #expect(runtime.state == .stopped)
        if !stopped { kill(running.pid, SIGKILL) }
    }

    @Test func attachesToAnIsolatedNetworkAndDetachesOnStop() async throws {
        guard let installation = try? QEMUInstallation.locate(for: .arm64),
              let vars = installation.firmwareURL(named: "edk2-aarch64-vars.fd") else { return }
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        try FileManager.default.copyItem(at: vars, to: directory.appending(path: "efi-vars.fd"))
        let network = IsolatedNetworkConfiguration(name: "qemu-test")
        IsolatedNetworkManager.shared.register(config: network)
        defer { IsolatedNetworkManager.shared.unregister(networkID: network.id) }

        let configuration = VMConfiguration(
            name: "Isolated",
            engine: .qemu,
            qemu: QEMUConfiguration(architecture: .arm64, displayMode: .headless),
            cpuCount: 1,
            memoryBytes: 256 * 1024 * 1024,
            diskSizeBytes: 0,
            networks: [NetworkConfiguration(mode: .isolated, isolatedNetworkID: network.id)]
        )
        let runtime = VMRuntime(configuration: configuration, directoryURL: directory)
        runtime.start()
        defer { runtime.killQEMUProcess() }
        try #require(await waitUntil { runtime.state == .running }, "\(runtime.errorMessage ?? "no error")")
        #expect(await waitUntil { IsolatedNetworkManager.shared.status(for: network.id).portCount == 1 })

        runtime.forceStop()
        #expect(await waitUntil { runtime.state == .stopped })
        #expect(await waitUntil { IsolatedNetworkManager.shared.status(for: network.id).portCount == 0 })
    }

    @Test func reportsACrashedQEMU() async throws {
        guard let installation = try? QEMUInstallation.locate(for: .arm64),
              let vars = installation.firmwareURL(named: "edk2-aarch64-vars.fd") else { return }
        let directory = try makeDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        try FileManager.default.copyItem(at: vars, to: directory.appending(path: "efi-vars.fd"))

        let configuration = VMConfiguration(
            name: "Crash",
            engine: .qemu,
            qemu: QEMUConfiguration(architecture: .arm64, displayMode: .headless),
            cpuCount: 1,
            memoryBytes: 256 * 1024 * 1024,
            diskSizeBytes: 0,
            networks: []
        )
        let runtime = VMRuntime(configuration: configuration, directoryURL: directory)
        runtime.start()
        try #require(await waitUntil { runtime.state == .running }, "\(runtime.errorMessage ?? "no error")")

        let running = try #require(QEMUProcessSupervisor.runningProcess(in: directory))
        kill(running.pid, SIGABRT)
        #expect(await waitUntil { runtime.state == .error })
        #expect(runtime.errorMessage?.contains("signal") == true)
    }
}
