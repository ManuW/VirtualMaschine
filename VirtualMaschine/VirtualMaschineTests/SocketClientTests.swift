//
//  SocketClientTests.swift
//  VirtualMaschineTests
//

import Darwin
import Foundation
import Testing
@testable import VirtualMaschine

@Suite
@MainActor
struct QMPClientTests {
    /// Sends the greeting and answers every command except "stop".
    private nonisolated static func serveQMP(_ client: Int32) {
        func send(_ text: String) { TestIO.write(Data((text + "\r\n").utf8), to: client) }
        send(#"{"QMP": {"version": {}, "capabilities": []}}"#)
        while let line = TestIO.readLine(client),
              let object = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any],
              let command = object["execute"] as? String,
              let id = object["id"] as? Int {
            switch command {
            case "stop":
                continue
            case "query-block":
                send(#"{"event": "RESUME", "data": {}}"#)
                send(#"{"return": [1, 2], "id": \#(id)}"#)
            case "quit":
                return // Close without answering.
            default:
                send(#"{"return": {}, "id": \#(id)}"#)
            }
        }
    }

    @Test func timesOutDeliversEventsAndReturnsNonObjects() async throws {
        let server = try UnixTestServer()
        server.serve(Self.serveQMP)

        let client = QMPClient()
        defer { client.close() }
        var events: [String] = []
        client.onEvent = { name, _ in events.append(name) }
        try await client.connect(to: server.path, timeout: 5)

        await #expect(throws: QMPClientError.self) {
            _ = try await client.execute("stop", timeout: 0.3)
        }

        let value = try await client.executeValue("query-block")
        #expect(value as? [Int] == [1, 2])
        #expect(events == ["RESUME"])

        // A closed connection fails the pending command instead of hanging or raising SIGPIPE.
        await #expect(throws: QMPClientError.self) {
            _ = try await client.execute("quit")
        }
        #expect(!client.isConnected)
    }
}

@Suite
struct VMNetdClientTests {
    /// Receives the attach request and the passed descriptor, then answers.
    private static func receiveDescriptor(from client: Int32) -> (request: String, descriptor: Int32)? {
        var payload = [UInt8](repeating: 0, count: 1024)
        var control = [UInt8](repeating: 0, count: 64)
        var descriptor: Int32 = -1
        let received = payload.withUnsafeMutableBytes { payloadBytes in
            control.withUnsafeMutableBytes { controlBytes in
                var iov = iovec(iov_base: payloadBytes.baseAddress, iov_len: payloadBytes.count)
                return withUnsafeMutablePointer(to: &iov) { iovPointer in
                    var message = msghdr()
                    message.msg_iov = iovPointer
                    message.msg_iovlen = 1
                    message.msg_control = controlBytes.baseAddress
                    message.msg_controllen = socklen_t(controlBytes.count)
                    let n = recvmsg(client, &message, 0)
                    if n > 0 && message.msg_controllen >= 16 {
                        descriptor = controlBytes.load(fromByteOffset: 12, as: Int32.self)
                    }
                    return n
                }
            }
        }
        guard received > 0, descriptor >= 0 else { return nil }
        return (String(decoding: payload[0..<received], as: UTF8.self), descriptor)
    }

    @Test func passesTheDescriptorToTheDaemon() throws {
        let server = try UnixTestServer()
        server.serve { client in
            guard let attach = Self.receiveDescriptor(from: client) else { return }
            TestIO.write(Data(attach.request.utf8), to: attach.descriptor)
            close(attach.descriptor)
            TestIO.write(Data("{\"ok\":true}\n".utf8), to: client)
        }

        let fd = try VMNetdClient.attach(controlSocketPath: server.path, vmName: "lab-vm")
        defer { close(fd) }
        let echoed = try #require(TestIO.read(fd))
        let request = try #require(try JSONSerialization.jsonObject(with: echoed) as? [String: String])
        #expect(request == ["cmd": "attach", "name": "lab-vm", "role": "vz"])
        #expect(fcntl(fd, F_GETFL) & O_NONBLOCK == 0)
        #expect(fcntl(fd, F_GETFD) & FD_CLOEXEC != 0)
    }

    @Test func givesUpOnASilentDaemon() throws {
        let server = try UnixTestServer()
        server.serve { _ in sleep(3) }

        let start = Date()
        #expect(throws: VMConfigurationBuilderError.self) {
            _ = try VMNetdClient.attach(controlSocketPath: server.path, vmName: "vm", timeout: 0.5)
        }
        #expect(Date().timeIntervalSince(start) < 2.5)
    }

    @Test func consoleDoesNotSplitUTF8Sequences() {
        let euro = Data("a€".utf8) // 61 E2 82 AC
        #expect(ConsoleSession.completeUTF8Length(of: euro) == 4)
        #expect(ConsoleSession.completeUTF8Length(of: euro.prefix(3)) == 1)
        #expect(ConsoleSession.completeUTF8Length(of: euro.prefix(2)) == 1)
        #expect(ConsoleSession.completeUTF8Length(of: Data()) == 0)
    }
}
