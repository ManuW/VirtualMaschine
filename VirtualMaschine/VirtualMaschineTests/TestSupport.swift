//
//  TestSupport.swift
//  VirtualMaschineTests
//

import Darwin
import Foundation
@testable import VirtualMaschine

/// Minimal blocking Unix socket server for protocol tests.
final class UnixTestServer: @unchecked Sendable {
    let path: String
    private let fd: Int32

    init() throws {
        path = "/tmp/vmtest-\(UUID().uuidString.prefix(8)).sock"
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0,
              SocketUtilities.withUnixAddress(path, { Darwin.bind(fd, $0, $1) }) == 0,
              listen(fd, 4) == 0 else {
            throw CocoaError(.fileWriteUnknown)
        }
        self.fd = fd
    }

    deinit {
        close(fd)
        unlink(path)
    }

    /// Accepts one client on a background thread and hands it to `handler`.
    func serve(_ handler: @escaping @Sendable (Int32) -> Void) {
        let listener = fd
        Thread.detachNewThread {
            let client = accept(listener, nil, nil)
            guard client >= 0 else { return }
            SocketUtilities.setNoSigPipe(client)
            handler(client)
            close(client)
        }
    }
}

enum TestIO {
    static func write(_ data: Data, to fd: Int32) {
        data.withUnsafeBytes { raw in
            var offset = 0
            while offset < raw.count {
                let n = Darwin.write(fd, raw.baseAddress! + offset, raw.count - offset)
                if n <= 0 { return }
                offset += n
            }
        }
    }

    /// Reads once, waiting at most `timeout` seconds. `nil` on timeout, error or end of file.
    static func read(_ fd: Int32, timeout: TimeInterval = 2, maximum: Int = 70_000) -> Data? {
        var descriptor = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        guard poll(&descriptor, 1, Int32(timeout * 1000)) > 0 else { return nil }
        var buffer = [UInt8](repeating: 0, count: maximum)
        let n = Darwin.read(fd, &buffer, buffer.count)
        return n > 0 ? Data(buffer[0..<n]) : nil
    }

    /// Reads until a newline arrives.
    static func readLine(_ fd: Int32) -> String? {
        var data = Data()
        while !data.contains(0x0A) {
            guard let chunk = read(fd, timeout: 5, maximum: 1) else { return nil }
            data.append(chunk)
        }
        return String(decoding: data, as: UTF8.self)
    }

    static func waitUntil(timeout: TimeInterval = 5, _ condition: () -> Bool) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if condition() { return true }
            usleep(20_000)
        }
        return condition()
    }
}

/// Deterministic generator so fuzz failures can be reproduced.
struct SeededGenerator: RandomNumberGenerator {
    private var state: UInt64

    init(seed: UInt64) { state = seed }

    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

enum TestFrames {
    static let broadcast: [UInt8] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff]

    static func ethernet(to destination: [UInt8], from source: [UInt8], type: UInt16 = 0x88b5, payload: [UInt8]) -> Data {
        Data(destination + source + [UInt8(type >> 8), UInt8(type & 0xff)] + payload)
    }

    static func mac(_ last: UInt8) -> [UInt8] { [0x02, 0, 0, 0, 0, last] }

    /// A DHCPv4 client message. The overrides produce malformed packets.
    static func dhcpv4(
        type: UInt8,
        mac: [UInt8],
        requestedIP: [UInt8]? = nil,
        udpLength: Int? = nil,
        totalLength: Int? = nil,
        fragmentField: UInt16 = 0
    ) -> Data {
        var bootp = [UInt8](repeating: 0, count: 236)
        bootp[0] = 1
        bootp[1] = 1
        bootp[2] = 6
        bootp.replaceSubrange(28..<34, with: mac)
        bootp += [99, 130, 83, 99, 53, 1, type]
        if let requestedIP { bootp += [50, 4] + requestedIP }
        bootp.append(255)

        let udpLen = udpLength ?? 8 + bootp.count
        let udp: [UInt8] = [0, 68, 0, 67, UInt8(udpLen >> 8), UInt8(udpLen & 0xff), 0, 0] + bootp
        let total = totalLength ?? 20 + udp.count
        var ip: [UInt8] = [0x45, 0, UInt8(total >> 8), UInt8(total & 0xff), 0, 0,
                           UInt8(fragmentField >> 8), UInt8(fragmentField & 0xff), 64, 17, 0, 0]
        ip += [0, 0, 0, 0, 255, 255, 255, 255]
        return ethernet(to: broadcast, from: mac, type: 0x0800, payload: ip + udp)
    }

    static func ipv6(mac: [UInt8], source: [UInt8]? = nil, nextHeader: UInt8, payload: [UInt8]) -> Data {
        var header: [UInt8] = [0x60, 0, 0, 0, UInt8(payload.count >> 8), UInt8(payload.count & 0xff), nextHeader, 255]
        header += source ?? ([0xfe, 0x80] + [UInt8](repeating: 0, count: 13) + [mac[5]])
        header += [0xff, 0x02] + [UInt8](repeating: 0, count: 11) + [1, 0, 2]
        return ethernet(to: [0x33, 0x33, 0, 1, 0, 2], from: mac, type: 0x86DD, payload: header + payload)
    }

    static func dhcpv6(type: UInt8, mac: [UInt8], options: [(UInt16, [UInt8])]) -> Data {
        var message: [UInt8] = [type, 1, 2, 3]
        for (code, value) in options {
            message += [UInt8(code >> 8), UInt8(code & 0xff), UInt8(value.count >> 8), UInt8(value.count & 0xff)] + value
        }
        let length = 8 + message.count
        let udp: [UInt8] = [0x02, 0x22, 0x02, 0x23, UInt8(length >> 8), UInt8(length & 0xff), 0, 0] + message
        return ipv6(mac: mac, nextHeader: 17, payload: udp)
    }
}
