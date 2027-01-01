import Testing
import Foundation
import Darwin
import CVMNet
@testable import VMNetCore

private final class Events: @unchecked Sendable {
    let closed = DispatchSemaphore(value: 0)
}

/// A ControlConnection on one end of a socketpair; the test plays the client on the other.
private final class Harness: @unchecked Sendable {
    let peer: Int32
    let events = Events()
    let queue = DispatchQueue(label: "test.control")
    private let lock = NSLock()
    private var storedLines: [String] = []
    private var takenFDs: [Int32] = []
    private var connection: ControlConnection?

    var lines: [String] { lock.lock(); defer { lock.unlock() }; return storedLines }

    init(reply: @escaping @Sendable (String) -> [String: Any] = { _ in ["ok": true] }) {
        var fds: [Int32] = [0, 0]
        precondition(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0)
        peer = fds[1]
        var timeout = timeval(tv_sec: 5, tv_usec: 0)
        setsockopt(peer, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        UnixSocket.disableSIGPIPE(peer)
        let events = events
        let connection = ControlConnection(
            fd: fds[0],
            queue: queue,
            onLine: { [weak self] connection, data in
                let line = String(decoding: data, as: UTF8.self)
                self?.record(line)
                connection.send(reply(line))
            },
            onClose: { _ in events.closed.signal() }
        )
        self.connection = connection
        queue.sync { connection.start() }
    }

    deinit { close(peer) }

    private func record(_ line: String) {
        lock.lock(); storedLines.append(line); lock.unlock()
    }

    func write(_ text: String, fd: Int32 = -1) {
        let bytes = Array(text.utf8)
        var offset = 0
        while offset < bytes.count {
            let n = bytes.withUnsafeBytes { cvmnet_sendmsg_fd(peer, $0.baseAddress! + offset, $0.count - offset, offset == 0 ? fd : -1) }
            if n <= 0 { return }
            offset += n
        }
    }

    /// Reads until a newline or EOF.
    func readLine() -> Data {
        var data = Data()
        var buf = [UInt8](repeating: 0, count: 1024)
        while true {
            let n = read(peer, &buf, buf.count)
            if n <= 0 { break }
            data.append(buf, count: n)
            if buf[0..<n].contains(0x0A) { break }
        }
        return data
    }

    func waitClosed() -> Bool { events.closed.wait(timeout: .now() + 5) == .success }
}

/// True once every copy of the pipe's write end has been closed.
private func reachedEOF(_ readEnd: Int32) -> Bool {
    UnixSocket.setNonBlocking(readEnd)
    var byte: UInt8 = 0
    let deadline = Date(timeIntervalSinceNow: 2)
    repeat {
        if read(readEnd, &byte, 1) == 0 { return true }
        usleep(1000)
    } while Date() < deadline
    return false
}

private func makePipe() -> (read: Int32, write: Int32) {
    var fds: [Int32] = [0, 0]
    precondition(pipe(&fds) == 0)
    return (fds[0], fds[1])
}

struct ControlConnectionTests {
    /// H6: responses larger than the socket buffer must arrive completely.
    @Test func sendsLargeResponsesCompletely() throws {
        let payload = String(repeating: "x", count: 1_000_000)
        let harness = Harness { _ in ["data": payload] }
        harness.write("{}\n")
        let response = harness.readLine()
        let object = try #require(try JSONSerialization.jsonObject(with: response) as? [String: Any])
        #expect(object["data"] as? String == payload)
    }

    @Test func deliversPendingResponseAfterHalfClose() {
        let harness = Harness { _ in ["data": String(repeating: "y", count: 200_000)] }
        harness.write("{}\n")
        shutdown(harness.peer, SHUT_WR)
        #expect(harness.readLine().count > 200_000)
        #expect(harness.waitClosed())
    }

    @Test func splitsLinesAcrossReads() {
        let harness = Harness()
        harness.write("one\ntw")
        _ = harness.readLine()
        harness.write("o\n")
        _ = harness.readLine()
        #expect(harness.lines == ["one", "two"])
    }

    /// M2
    @Test func closesOnOversizedLine() {
        let harness = Harness()
        harness.write(String(repeating: "a", count: ControlConnection.maxLineLength + 1))
        #expect(String(decoding: harness.readLine(), as: UTF8.self).contains("line_too_long"))
        #expect(harness.waitClosed())
        #expect(harness.lines.isEmpty)
    }

    /// M1: received descriptors that nobody takes must not stay open.
    @Test func closesUnusedPassedDescriptors() {
        let harness = Harness()
        let (r, w) = makePipe()
        harness.write("ping\n", fd: w)
        close(w)
        _ = harness.readLine()
        #expect(reachedEOF(r))
        close(r)
    }

    @Test func closesPassedDescriptorOnDisconnect() {
        let harness = Harness()
        let (r, w) = makePipe()
        harness.write("incomplete", fd: w)
        close(w)
        shutdown(harness.peer, SHUT_RDWR)
        #expect(harness.waitClosed())
        #expect(reachedEOF(r))
        close(r)
    }

    @Test func privilegedCommandsRequireRoot() {
        for command in ["shutdown", "config.patch", "config.set"] {
            #expect(ControlPolicy.isAllowed(command: command, peerUID: 0))
            #expect(!ControlPolicy.isAllowed(command: command, peerUID: 501))
            #expect(!ControlPolicy.isAllowed(command: command, peerUID: nil))
        }
        for command in ["status", "clients", "leases", "neighbors", "config.get", "attach", "ping", "version"] {
            #expect(ControlPolicy.isAllowed(command: command, peerUID: 501))
        }
    }

    @Test func readsPeerCredentials() {
        var fds: [Int32] = [0, 0]
        precondition(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0)
        defer { close(fds[0]); close(fds[1]) }
        #expect(UnixSocket.peerUID(fds[0]) == geteuid())
    }

    @Test func rateLimiterSuppressesAndCounts() {
        let limiter = RateLimiter(interval: 10)
        let start = Date()
        #expect(limiter.admit("k", now: start) == 0)
        #expect(limiter.admit("k", now: start + 1) == nil)
        #expect(limiter.admit("k", now: start + 2) == nil)
        #expect(limiter.admit("other", now: start + 2) == 0)
        #expect(limiter.admit("k", now: start + 11) == 2)
    }
}
