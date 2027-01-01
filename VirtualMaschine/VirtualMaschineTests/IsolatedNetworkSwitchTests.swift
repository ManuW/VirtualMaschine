//
//  IsolatedNetworkSwitchTests.swift
//  VirtualMaschineTests
//

import Darwin
import Foundation
import Testing
@testable import VirtualMaschine

@Suite
struct L2SwitchStateTests {
    private let a = UUID(), b = UUID(), c = UUID()

    private func frame(to destination: UInt8, from source: UInt8) -> Data {
        TestFrames.ethernet(to: TestFrames.mac(destination), from: TestFrames.mac(source), payload: [0])
    }

    @Test func learnsFloodsAndAges() {
        var state = L2SwitchState()
        let ports = [a, b, c]
        let start = ContinuousClock.now

        #expect(Set(state.destinations(for: frame(to: 2, from: 1), sourceID: a, portIDs: ports, now: start)) == [b, c])
        #expect(state.destinations(for: frame(to: 1, from: 2), sourceID: b, portIDs: ports, now: start) == [a])

        let later = start + L2SwitchState.agingTime
        #expect(Set(state.destinations(for: frame(to: 1, from: 2), sourceID: b, portIDs: ports, now: later)) == [a, c])

        state.remove(portID: a)
        #expect(state.addressCount == 1)
    }

    @Test func limitsAddressesPerPort() {
        var state = L2SwitchState()
        for index in 0..<(L2SwitchState.maximumAddressesPerPort * 2) {
            let source: [UInt8] = [0x02, 0, 0, 0, UInt8(index >> 8), UInt8(index & 0xff)]
            let frame = TestFrames.ethernet(to: TestFrames.broadcast, from: source, payload: [0])
            _ = state.destinations(for: frame, sourceID: a, portIDs: [a, b])
        }
        #expect(state.addressCount == L2SwitchState.maximumAddressesPerPort)
    }
}

/// End to end through real sockets; every test uses its own network.
@Suite
struct IsolatedNetworkRuntimeTests {
    private func makeRuntime(dhcp: Bool = false) -> IsolatedNetworkRuntime {
        var configuration = IsolatedNetworkConfiguration(name: "switch-test")
        configuration.dhcpV4Enabled = dhcp
        return IsolatedNetworkRuntime(networkID: configuration.id, config: configuration)
    }

    private func connectStream(_ runtime: IsolatedNetworkRuntime) throws -> Int32 {
        let before = runtime.status().portCount
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        try #require(SocketUtilities.connect(fd, toUnixPath: runtime.qemuSocketPath))
        SocketUtilities.setNoSigPipe(fd)
        #expect(TestIO.waitUntil { runtime.status().portCount == before + 1 })
        return fd
    }

    private func framed(_ frame: Data) -> Data {
        var length = UInt32(frame.count).bigEndian
        return Data(bytes: &length, count: 4) + frame
    }

    @Test func forwardsBetweenDatagramAndStreamPorts() throws {
        let runtime = makeRuntime()
        defer { runtime.shutdown() }
        let first = try runtime.makeVZFileHandle()
        let second = try runtime.makeVZFileHandle()
        let stream = try connectStream(runtime)
        defer { close(stream) }

        let hello = TestFrames.ethernet(to: TestFrames.broadcast, from: TestFrames.mac(1), payload: [1, 2, 3])
        TestIO.write(hello, to: first.handle.fileDescriptor)
        #expect(TestIO.read(second.handle.fileDescriptor) == hello)
        #expect(TestIO.read(stream) == framed(hello))
        #expect(TestIO.read(first.handle.fileDescriptor, timeout: 0.1) == nil)

        // The answer is split across writes and goes to the learned port only.
        let answer = TestFrames.ethernet(to: TestFrames.mac(1), from: TestFrames.mac(2), payload: [4])
        let bytes = framed(answer)
        TestIO.write(bytes.prefix(3), to: stream)
        usleep(20_000)
        TestIO.write(Data(bytes.dropFirst(3)), to: stream)
        #expect(TestIO.read(first.handle.fileDescriptor) == answer)
        #expect(TestIO.read(second.handle.fileDescriptor, timeout: 0.1) == nil)

        // Runt frames are dropped.
        TestIO.write(Data(TestFrames.broadcast), to: first.handle.fileDescriptor)
        #expect(TestIO.read(second.handle.fileDescriptor, timeout: 0.2) == nil)
    }

    @Test func slowStreamReaderKeepsFramingIntact() throws {
        let runtime = makeRuntime()
        defer { runtime.shutdown() }
        let sender = try runtime.makeVZFileHandle()
        let stream = try connectStream(runtime)
        defer { close(stream) }

        // About 12 MiB while nobody reads: far more than the socket buffer and the queue hold.
        let count = 1500
        for index in 0..<count {
            let payload = [UInt8](repeating: UInt8(index % 251), count: 8000)
            let frame = TestFrames.ethernet(to: TestFrames.broadcast, from: TestFrames.mac(1), payload: payload)
            var result = -1
            var failure: Int32 = 0
            repeat {
                (result, failure) = frame.withUnsafeBytes {
                    let n = Darwin.write(sender.handle.fileDescriptor, $0.baseAddress, $0.count)
                    return (n, n < 0 ? errno : 0)
                }
                if result < 0 { usleep(1000) }
            } while [ENOBUFS, EAGAIN, EINTR].contains(failure)
            try #require(result == frame.count, "errno \(failure)")
        }
        usleep(200_000)

        var received = Data()
        while let chunk = TestIO.read(stream, timeout: 0.5) {
            received.append(chunk)
        }

        var frames = 0
        var offset = 0
        while offset < received.count {
            try #require(received.count - offset >= 4, "truncated length prefix")
            let length = Int(received[offset..<(offset + 4)].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) })
            try #require(length == 8014, "framing lost after \(frames) frames")
            try #require(received.count - offset - 4 >= length, "truncated frame")
            let payload = received[(offset + 18)..<(offset + 4 + length)]
            try #require(payload.allSatisfy { $0 == payload.first })
            offset += 4 + length
            frames += 1
        }
        #expect(frames > 0 && frames < count)
        #expect(runtime.status().portCount == 2)
    }

    @Test func detachesPorts() throws {
        let runtime = makeRuntime()
        defer { runtime.shutdown() }
        let first = try runtime.makeVZFileHandle()
        var second: FileHandle? = try runtime.makeVZFileHandle().handle
        _ = second
        #expect(runtime.status().portCount == 2)

        // A closed peer is noticed when the switch next sends to it.
        second = nil
        let frame = TestFrames.ethernet(to: TestFrames.broadcast, from: TestFrames.mac(1), payload: [0])
        TestIO.write(frame, to: first.handle.fileDescriptor)
        #expect(TestIO.waitUntil { runtime.status().portCount == 1 })

        runtime.removePort(first.portID)
        #expect(runtime.isEmpty)
    }

    @Test func emptyDatagramDoesNotCloseThePort() throws {
        let runtime = makeRuntime()
        defer { runtime.shutdown() }
        let first = try runtime.makeVZFileHandle()
        let second = try runtime.makeVZFileHandle()
        var byte: UInt8 = 0
        #expect(Darwin.write(first.handle.fileDescriptor, &byte, 0) == 0)

        let frame = TestFrames.ethernet(to: TestFrames.broadcast, from: TestFrames.mac(1), payload: [0])
        TestIO.write(frame, to: first.handle.fileDescriptor)
        #expect(TestIO.read(second.handle.fileDescriptor) == frame)
        #expect(runtime.status().portCount == 2)
    }

    @Test func keepsLeasesWhenTheConfigurationIsRegisteredAgain() throws {
        var configuration = IsolatedNetworkConfiguration(name: "lease-test")
        let runtime = IsolatedNetworkRuntime(networkID: configuration.id, config: configuration)
        defer { runtime.shutdown() }
        let port = try runtime.makeVZFileHandle()
        let mac = TestFrames.mac(7)

        TestIO.write(TestFrames.dhcpv4(type: 3, mac: mac, requestedIP: [192, 168, 56, 150]), to: port.handle.fileDescriptor)
        #expect(TestIO.read(port.handle.fileDescriptor) != nil)
        #expect(runtime.status().dhcpV4Leases.count == 1)

        runtime.updateConfig(configuration)
        configuration.name = "renamed"
        runtime.updateConfig(configuration)
        #expect(runtime.status().dhcpV4Leases.count == 1)
    }

    @Test func doesNotTakeOverAnotherListenersSocket() throws {
        let configuration = IsolatedNetworkConfiguration(name: "owner")
        let owner = IsolatedNetworkRuntime(networkID: configuration.id, config: configuration)
        defer { owner.shutdown() }
        let intruder = IsolatedNetworkRuntime(networkID: configuration.id, config: configuration)

        #expect(throws: IsolatedNetworkError.self) { try intruder.ensureQEMUSocket() }
        intruder.shutdown()
        try owner.ensureQEMUSocket()

        let directory = (owner.qemuSocketPath as NSString).deletingLastPathComponent
        let permissions = try FileManager.default.attributesOfItem(atPath: directory)[.posixPermissions] as? Int
        #expect(permissions == 0o700)

        // A removed socket file is recreated.
        unlink(owner.qemuSocketPath)
        try owner.ensureQEMUSocket()
        // The liveness probes above were short-lived connections; let them drain.
        #expect(TestIO.waitUntil { owner.status().portCount == 0 })
        let stream = try connectStream(owner)
        close(stream)
    }

    @Test func concurrentAccessFromSeveralThreads() throws {
        let runtime = makeRuntime(dhcp: true)
        defer { runtime.shutdown() }
        let sender = try runtime.makeVZFileHandle()

        DispatchQueue.concurrentPerform(iterations: 200) { index in
            switch index % 4 {
            case 0:
                if let port = try? runtime.makeVZFileHandle() { runtime.removePort(port.portID) }
            case 1:
                TestIO.write(TestFrames.dhcpv4(type: 1, mac: TestFrames.mac(UInt8(index))), to: sender.handle.fileDescriptor)
            case 2:
                var configuration = IsolatedNetworkConfiguration(id: runtime.networkID, name: "n\(index)")
                configuration.dhcpV4LeaseSeconds = 60 + index
                runtime.updateConfig(configuration)
            default:
                _ = runtime.status()
            }
        }
        #expect(TestIO.waitUntil { runtime.status().portCount == 1 })
    }

    @Test @MainActor func managerRejectsUnknownNetworks() {
        #expect(throws: IsolatedNetworkError.self) {
            _ = try IsolatedNetworkManager.shared.runtime(for: UUID())
        }
    }
}
