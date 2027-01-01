//
//  QMPClient.swift
//  VirtualMaschine
//

import Foundation
import Darwin

nonisolated enum QMPClientError: LocalizedError {
    case connectionFailed(String)
    case notConnected
    case timeout(String)
    case commandFailed(String)
    case protocolError(String)

    var errorDescription: String? {
        switch self {
        case .connectionFailed(let path):
            return "Could not connect to the QEMU control socket at \(path)."
        case .notConnected:
            return "The QEMU control socket is not connected."
        case .timeout(let command):
            return "QEMU did not answer the “\(command)” command in time."
        case .commandFailed(let message):
            return "QEMU rejected a command: \(message)"
        case .protocolError(let message):
            return "Unexpected QEMU protocol message: \(message)"
        }
    }
}

/// Minimal QMP (QEMU Machine Protocol) client over a Unix domain socket.
@MainActor
final class QMPClient {
    nonisolated static let defaultCommandTimeout: TimeInterval = 10

    /// Asynchronous QMP events such as `STOP`, `RESUME` or `SHUTDOWN`, delivered in order.
    var onEvent: ((_ name: String, _ data: [String: Any]) -> Void)?

    private var fd: Int32 = -1
    private var readSource: DispatchSourceRead?
    private var buffer = Data()
    private var nextID = 1
    private var pending: [Int: CheckedContinuation<Result<Any, Error>, Never>] = [:]
    private var greetingContinuation: CheckedContinuation<Void, Error>?
    private var greetingReceived = false
    private var isClosed = false

    var isConnected: Bool {
        fd >= 0 && !isClosed
    }

    /// Connects to the QMP socket, retrying until the socket appears (QEMU creates it during startup).
    func connect(to path: String, timeout: TimeInterval = 15) async throws {
        let deadline = Date().addingTimeInterval(timeout)
        var lastError: Error = QMPClientError.connectionFailed(path)

        while Date() < deadline {
            if isClosed { throw QMPClientError.notConnected }

            let candidate = socket(AF_UNIX, SOCK_STREAM, 0)
            guard candidate >= 0 else {
                throw QMPClientError.connectionFailed(path)
            }

            SocketUtilities.setCloseOnExec(candidate)
            SocketUtilities.setNoSigPipe(candidate)
            SocketUtilities.setTimeout(candidate, option: SO_SNDTIMEO, seconds: 2)

            if SocketUtilities.connect(candidate, toUnixPath: path) {
                startReading(candidate)
                break
            }

            lastError = QMPClientError.connectionFailed(path)
            Darwin.close(candidate)
            try? await Task.sleep(for: .milliseconds(100))
        }

        guard fd >= 0 else {
            throw lastError
        }

        // Wait for the QMP greeting, then negotiate capabilities.
        try await waitForGreeting(timeout: max(1, deadline.timeIntervalSinceNow))
        _ = try await execute("qmp_capabilities")
    }

    /// The source runs on the main queue, so messages are handled in the order received.
    private func startReading(_ descriptor: Int32) {
        fd = descriptor
        let source = DispatchSource.makeReadSource(fileDescriptor: descriptor, queue: .main)
        source.setEventHandler { [weak self, weak source] in
            MainActor.assumeIsolated {
                guard let self else { source?.cancel(); return }
                self.readAvailable()
            }
        }
        // Closing here guarantees the source no longer watches the descriptor.
        source.setCancelHandler {
            Darwin.close(descriptor)
        }
        readSource = source
        source.resume()
    }

    private func readAvailable() {
        guard fd >= 0 else { return }
        var chunk = [UInt8](repeating: 0, count: 65536)
        // One read per readiness event never blocks.
        let n = Darwin.read(fd, &chunk, chunk.count)
        if n > 0 {
            consume(Data(chunk[0..<n]))
        } else if n == 0 || (errno != EINTR && errno != EAGAIN) {
            // EOF: QEMU closed the connection or exited.
            close()
        }
    }

    private func waitForGreeting(timeout: TimeInterval) async throws {
        if greetingReceived { return }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            greetingContinuation = continuation
            Task { @MainActor [weak self] in
                try? await Task.sleep(for: .seconds(timeout))
                guard let self, let continuation = self.greetingContinuation else { return }
                self.greetingContinuation = nil
                continuation.resume(throwing: QMPClientError.timeout("qmp_capabilities"))
            }
        }
    }

    /// Runs a command whose result, if any, is a JSON object.
    @discardableResult
    func execute(
        _ command: String,
        arguments: [String: Any] = [:],
        timeout: TimeInterval = QMPClient.defaultCommandTimeout
    ) async throws -> [String: Any] {
        try await executeValue(command, arguments: arguments, timeout: timeout) as? [String: Any] ?? [:]
    }

    /// Runs a command and returns its `return` value (object, array, string or number).
    func executeValue(
        _ command: String,
        arguments: [String: Any] = [:],
        timeout: TimeInterval = QMPClient.defaultCommandTimeout
    ) async throws -> Any {
        guard isConnected else {
            throw QMPClientError.notConnected
        }

        let id = nextID
        nextID += 1

        var payload: [String: Any] = ["execute": command, "id": id]
        if !arguments.isEmpty {
            payload["arguments"] = arguments
        }

        let data: Data
        do {
            data = try JSONSerialization.data(withJSONObject: payload, options: [])
        } catch {
            throw QMPClientError.protocolError(error.localizedDescription)
        }

        var line = data
        line.append(0x0A)

        // A hung QEMU keeps the socket open without answering.
        let timeoutTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(timeout))
            guard !Task.isCancelled else { return }
            self?.pending.removeValue(forKey: id)?.resume(returning: .failure(QMPClientError.timeout(command)))
        }
        defer { timeoutTask.cancel() }

        let result = await withCheckedContinuation { (continuation: CheckedContinuation<Result<Any, Error>, Never>) in
            pending[id] = continuation
            if !write(line) {
                pending.removeValue(forKey: id)?.resume(returning: .failure(QMPClientError.notConnected))
            }
        }

        return try result.get()
    }

    private func write(_ data: Data) -> Bool {
        guard fd >= 0 else { return false }
        return data.withUnsafeBytes { raw in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return false }
            var offset = 0
            while offset < raw.count {
                let written = Darwin.write(fd, base + offset, raw.count - offset)
                if written <= 0 {
                    if errno == EINTR { continue }
                    return false
                }
                offset += written
            }
            return true
        }
    }

    private func consume(_ data: Data) {
        buffer.append(data)

        while let newlineIndex = buffer.firstIndex(of: 0x0A) {
            let lineData = buffer.subdata(in: buffer.startIndex..<newlineIndex)
            buffer.removeSubrange(buffer.startIndex...newlineIndex)
            guard !lineData.isEmpty else { continue }
            handle(line: lineData)
        }
    }

    private func handle(line: Data) {
        guard let object = try? JSONSerialization.jsonObject(with: line) as? [String: Any] else {
            return
        }

        if object["QMP"] != nil {
            greetingReceived = true
            if let continuation = greetingContinuation {
                greetingContinuation = nil
                continuation.resume()
            }
            return
        }

        if let event = object["event"] as? String {
            onEvent?(event, object["data"] as? [String: Any] ?? [:])
            return
        }

        if let idValue = object["id"] as? NSNumber {
            let id = idValue.intValue
            guard let continuation = pending.removeValue(forKey: id) else { return }
            if let error = object["error"] as? [String: Any] {
                let description = error["desc"] as? String ?? "Unknown error"
                continuation.resume(returning: .failure(QMPClientError.commandFailed(description)))
            } else if let returnValue = object["return"] {
                continuation.resume(returning: .success(returnValue))
            } else {
                continuation.resume(returning: .failure(QMPClientError.protocolError("Missing return value")))
            }
        }
    }

    func close() {
        guard !isClosed else { return }
        isClosed = true

        readSource?.cancel() // Closes the descriptor.
        readSource = nil
        fd = -1

        let error = QMPClientError.notConnected
        if let continuation = greetingContinuation {
            greetingContinuation = nil
            continuation.resume(throwing: error)
        }
        let continuations = pending.values
        pending.removeAll()
        for continuation in continuations {
            continuation.resume(returning: .failure(error))
        }
    }
}
