import Foundation
import Darwin
import CVMNet

/// Authorization rules of the control socket.
public enum ControlPolicy {
    public static let rootOnlyCommands: Set<String> = ["shutdown", "config.patch", "config.set"]

    public static func isAllowed(command: String, peerUID: uid_t?) -> Bool {
        !rootOnlyCommands.contains(command) || peerUID == 0
    }
}

/// One JSON-line control connection with bounded buffers, fd passing and buffered output.
/// All members must be used on the queue passed to `init`.
public final class ControlConnection: @unchecked Sendable {
    public static let maxLineLength = 64 * 1024
    public static let maxPendingOutput = 4 * 1024 * 1024

    public let fd: Int32
    public let peerUID: uid_t?
    public private(set) var isClosed = false
    public private(set) var lastActivity = Date()

    private let queue: DispatchQueue
    private let onLine: @Sendable (ControlConnection, Data) -> Void
    private let onClose: @Sendable (ControlConnection) -> Void
    private var readSource: DispatchSourceRead?
    private var writeSource: DispatchSourceWrite?
    private var writeArmed = false
    private var input = Data()
    private var output = Data()
    private var pendingFD: Int32?
    private var inputClosed = false

    public init(
        fd: Int32,
        queue: DispatchQueue,
        onLine: @escaping @Sendable (ControlConnection, Data) -> Void,
        onClose: @escaping @Sendable (ControlConnection) -> Void
    ) {
        self.fd = fd
        self.queue = queue
        self.peerUID = UnixSocket.peerUID(fd)
        self.onLine = onLine
        self.onClose = onClose
        UnixSocket.setNonBlocking(fd)
        UnixSocket.disableSIGPIPE(fd)
    }

    public func start() {
        let fd = self.fd
        let sources = DispatchGroup()

        let read = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        read.setEventHandler { [weak self] in self?.receive() }
        sources.enter()
        read.setCancelHandler { sources.leave() }

        let write = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: queue)
        write.setEventHandler { [weak self] in self?.flush() }
        sources.enter()
        write.setCancelHandler { sources.leave() }

        sources.notify(queue: queue) { [self] in
            Darwin.close(fd)
            onClose(self)
        }

        readSource = read
        writeSource = write // stays suspended until a write would block
        read.resume()
    }

    /// Transfers ownership of the fd received with the current request to the caller.
    public func takePendingFD() -> Int32? {
        defer { pendingFD = nil }
        return pendingFD
    }

    public func send(_ object: [String: Any]) {
        guard !isClosed, var data = try? JSONSerialization.data(withJSONObject: object) else { return }
        data.append(0x0A)
        guard output.count + data.count <= Self.maxPendingOutput else {
            close()
            return
        }
        output.append(data)
        flush()
    }

    /// Writes pending output, waiting up to `timeout` seconds. Used before the daemon exits.
    public func flushBlocking(timeout: TimeInterval) {
        let deadline = Date(timeIntervalSinceNow: timeout)
        while !isClosed, !output.isEmpty, Date() < deadline {
            var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            _ = poll(&pfd, 1, 100)
            flush()
        }
    }

    public func close() {
        guard !isClosed else { return }
        isClosed = true
        discardPendingFD()
        input.removeAll()
        output.removeAll()
        closeInput()
        if let writeSource {
            writeSource.cancel()
            // A suspended source never runs its cancel handler.
            if !writeArmed { writeSource.resume() }
        }
        writeSource = nil
    }

    private func closeInput() {
        inputClosed = true
        readSource?.cancel()
        readSource = nil
    }

    private func discardPendingFD() {
        if let pendingFD { Darwin.close(pendingFD) }
        pendingFD = nil
    }

    private func receive() {
        guard !isClosed, !inputClosed else { return }
        var buf = [UInt8](repeating: 0, count: 4096)
        var receivedFD: Int32 = -1
        let n = cvmnet_recvmsg_fd(fd, &buf, buf.count, &receivedFD)
        if n > 0 {
            lastActivity = Date()
            if receivedFD >= 0 {
                discardPendingFD()
                pendingFD = receivedFD
            }
            input.append(buf, count: Int(n))
            processLines()
        } else if n == 0 {
            // The peer may only have shut down its sending side: deliver what is queued.
            closeInput()
            if output.isEmpty { close() }
        } else if errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR {
            close()
        }
    }

    private func processLines() {
        var start = input.startIndex
        while !isClosed, let newline = input[start...].firstIndex(of: 0x0A) {
            let line = Data(input[start..<newline])
            start = input.index(after: newline)
            if line.count > Self.maxLineLength { return rejectOversizedLine() }
            if !line.isEmpty { onLine(self, line) }
        }
        guard !isClosed else { return }
        input = Data(input[start...])
        if input.count > Self.maxLineLength { return rejectOversizedLine() }
        // No request is half-received, so an fd that nobody took is never going to be used.
        if input.isEmpty { discardPendingFD() }
    }

    private func rejectOversizedLine() {
        input.removeAll()
        discardPendingFD()
        closeInput()
        send(["ok": false, "error": "request line too long", "code": "line_too_long"])
        if output.isEmpty { close() }
    }

    private func flush() {
        guard !isClosed else { return }
        while !output.isEmpty {
            let n = output.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
            if n > 0 {
                lastActivity = Date()
                output = Data(output.dropFirst(n))
            } else if n < 0 && errno == EINTR {
                continue
            } else if n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                break
            } else {
                close()
                return
            }
        }
        setWriteArmed(!output.isEmpty)
        if output.isEmpty && inputClosed { close() }
    }

    private func setWriteArmed(_ armed: Bool) {
        guard let writeSource, armed != writeArmed else { return }
        writeArmed = armed
        if armed { writeSource.resume() } else { writeSource.suspend() }
    }
}
