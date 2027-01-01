//
//  VMRuntimeIntegrationTests.swift
//  VirtualMaschineTests
//

import Foundation
import Testing
import Virtualization
@testable import VirtualMaschine

/// Integration tests that boot a real ISO when one is available locally.
@Suite
@MainActor
struct VMRuntimeIntegrationTests {
    private func installerISOURL() -> URL? {
        if let path = ProcessInfo.processInfo.environment["VM_TEST_ISO_PATH"], !path.isEmpty {
            let url = URL(fileURLWithPath: path)
            if FileManager.default.fileExists(atPath: url.path) {
                return url
            }
        }

        let repositoryRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let defaultISO = repositoryRoot.appending(path: "debian-13.8.0-arm64-netinst.iso")
        if FileManager.default.fileExists(atPath: defaultISO.path) {
            return defaultISO
        }

        return nil
    }

    /// Needs no media: the firmware of an empty disk is enough to run the machine.
    @Test(arguments: [false, true])
    func isolatedNetworkPortFollowsTheMachine(stopWhileStarting: Bool) async throws {
        guard VZVirtualMachine.isSupported else { return }
        let root = FileManager.default.temporaryDirectory
            .appending(path: "VirtualMaschineIsolated-\(UUID().uuidString)", directoryHint: .isDirectory)
        defer { try? FileManager.default.removeItem(at: root) }
        let network = IsolatedNetworkConfiguration(name: "vz-test")
        IsolatedNetworkManager.shared.register(config: network)
        defer { IsolatedNetworkManager.shared.unregister(networkID: network.id) }

        let store = VMStore(rootURL: root)
        let configuration = VMConfiguration(
            name: "Isolated VZ",
            cpuCount: 2,
            memoryBytes: 1_073_741_824,
            diskSizeBytes: 1_073_741_824,
            networks: [NetworkConfiguration(mode: .isolated, isolatedNetworkID: network.id)]
        )
        try store.create(configuration)
        let runtime = VMRuntime(configuration: configuration, directoryURL: store.directoryURL(for: configuration.id))

        func wait(until condition: () -> Bool) async -> Bool {
            let deadline = Date().addingTimeInterval(20)
            while Date() < deadline && !condition() {
                try? await Task.sleep(for: .milliseconds(100))
            }
            return condition()
        }

        runtime.start()
        #expect(IsolatedNetworkManager.shared.status(for: network.id).portCount == 1)
        if !stopWhileStarting {
            // Firmware without a boot device may power off again on its own.
            #expect(await wait { runtime.state != .starting })
            #expect(runtime.state != .error, "\(runtime.errorMessage ?? "")")
        }

        runtime.forceStop()
        #expect(await wait { !runtime.state.isActive })
        #expect(runtime.state == .stopped, "\(runtime.errorMessage ?? "")")
        #expect(runtime.virtualMachine == nil)
        #expect(IsolatedNetworkManager.shared.status(for: network.id).portCount == 0)
    }

    /// A fake daemon stands in for vmnetd; `answers: false` simulates a hung one.
    @Test(arguments: [true, false])
    func vmnetdAttachDoesNotBlockTheMainActor(answers: Bool) async throws {
        guard VZVirtualMachine.isSupported else { return }
        let root = FileManager.default.temporaryDirectory
            .appending(path: "VirtualMaschineVMNetd-\(UUID().uuidString)", directoryHint: .isDirectory)
        defer { try? FileManager.default.removeItem(at: root) }
        let server = try UnixTestServer()
        server.serve { client in
            _ = TestIO.readLine(client)
            if answers {
                TestIO.write(Data("{\"ok\":true}\n".utf8), to: client)
            } else {
                sleep(2)
            }
        }

        let store = VMStore(rootURL: root)
        let configuration = VMConfiguration(
            name: "vmnetd VZ",
            cpuCount: 2,
            memoryBytes: 1_073_741_824,
            diskSizeBytes: 1_073_741_824,
            networks: [NetworkConfiguration(mode: .hostOnly, vmnetdSocketPath: server.path)]
        )
        try store.create(configuration)
        let runtime = VMRuntime(configuration: configuration, directoryURL: store.directoryURL(for: configuration.id))

        let start = Date()
        runtime.start()
        #expect(Date().timeIntervalSince(start) < 1)
        #expect(runtime.state == .starting)

        if answers {
            let deadline = Date().addingTimeInterval(20)
            while Date() < deadline && runtime.state == .starting {
                try await Task.sleep(for: .milliseconds(100))
            }
            #expect(runtime.state != .error, "\(runtime.errorMessage ?? "")")
        }

        runtime.forceStop()
        let deadline = Date().addingTimeInterval(15)
        while Date() < deadline && runtime.state.isActive {
            try await Task.sleep(for: .milliseconds(100))
        }
        #expect(runtime.state == .stopped, "\(runtime.errorMessage ?? "")")
    }

    @Test func startsAndStopsWithInstallerISO() async throws {
        guard let isoURL = installerISOURL() else {
            return
        }

        let root = FileManager.default.temporaryDirectory
            .appending(path: "VirtualMaschineIntegration-\(UUID().uuidString)", directoryHint: .isDirectory)
        defer { try? FileManager.default.removeItem(at: root) }

        let store = VMStore(rootURL: root.appending(path: "VMs", directoryHint: .isDirectory))
        let library = VMLibrary(store: store)
        let configuration = try library.create(
            name: "Integration Test",
            installerISO: isoURL,
            cpuCount: 2,
            memoryBytes: 2 * 1_073_741_824,
            diskSizeBytes: 4 * 1_073_741_824
        )

        let runtime = library.runtime(for: configuration)
        runtime.start()

        let deadline = Date().addingTimeInterval(60)
        while Date() < deadline {
            if runtime.state == .running || runtime.state == .error {
                break
            }
            try await Task.sleep(for: .milliseconds(200))
        }

        if runtime.state == .error {
            Issue.record("VM failed to start: \(runtime.errorMessage ?? "unknown error")")
            return
        }
        #expect(runtime.state == .running)

        // Give the firmware and installer boot loader time to start.
        try await Task.sleep(for: .seconds(10))
        #expect(runtime.state == .running)

        runtime.pause()
        let pauseDeadline = Date().addingTimeInterval(10)
        while Date() < pauseDeadline && runtime.state != .paused {
            try await Task.sleep(for: .milliseconds(100))
        }
        #expect(runtime.state == .paused)

        runtime.resume()
        let resumeDeadline = Date().addingTimeInterval(10)
        while Date() < resumeDeadline && runtime.state != .running {
            try await Task.sleep(for: .milliseconds(100))
        }
        #expect(runtime.state == .running)

        runtime.forceStop()
        let stopDeadline = Date().addingTimeInterval(15)
        while Date() < stopDeadline && runtime.state.isActive {
            try await Task.sleep(for: .milliseconds(100))
        }
        #expect(runtime.state == .stopped)
    }
}
