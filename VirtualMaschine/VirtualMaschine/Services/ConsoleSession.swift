//
//  ConsoleSession.swift
//  VirtualMaschine
//

import Foundation
import Observation
import Virtualization
import Darwin

/// Connects a guest console to the host.
///
/// Two backends are supported:
/// - Apple Virtualization: pipe-based attachment for a `VZVirtioConsolePortConfiguration`.
/// - QEMU: Unix domain socket connection to the `-serial unix:...` character device.
@MainActor
@Observable
final class ConsoleSession {
    private enum Backend {
        case pipes
        case socket(path: String)
    }

    private let backend: Backend
    private let inputPipe = Pipe()
    private let outputPipe = Pipe()
    private var inputWriteHandle: FileHandle?
    private var readSource: DispatchSourceRead?
    /// Bytes of a UTF-8 sequence split across two reads.
    private var undecoded = Data()
    private var isClosed = false
    private var connectTask: Task<Void, Never>?

    private(set) var output: String = ""

    /// Pipe-based console for Apple Virtualization guests.
    init() {
        backend = .pipes
        inputWriteHandle = inputPipe.fileHandleForWriting
        let reading = outputPipe.fileHandleForReading
        startReading(reading.fileDescriptor) {
            try? reading.close()
        }
    }

    /// Socket-based console for QEMU guests. Connects lazily once QEMU creates the socket.
    init(socketPath: String) {
        backend = .socket(path: socketPath)
        connectTask = Task { @MainActor [weak self] in
            await self?.connectSocket(path: socketPath)
        }
    }

    /// Attachment for a `VZVirtioConsolePortConfiguration`. Only valid for the pipe backend.
    var attachment: VZFileHandleSerialPortAttachment {
        VZFileHandleSerialPortAttachment(
            fileHandleForReading: inputPipe.fileHandleForReading,
            fileHandleForWriting: outputPipe.fileHandleForWriting
        )
    }

    func send(_ text: String) {
        guard !isClosed, let handle = inputWriteHandle else { return }
        do {
            try handle.write(contentsOf: Data(text.utf8))
        } catch {
            // The socket or pipe is closed when the guest stops; ignore write failures.
        }
    }

    func close() {
        guard !isClosed else { return }
        isClosed = true

        connectTask?.cancel()
        connectTask = nil

        // The cancel handler closes the descriptor that was being read.
        readSource?.cancel()
        readSource = nil

        try? inputWriteHandle?.close()
        if case .pipes = backend {
            try? inputPipe.fileHandleForReading.close()
            try? outputPipe.fileHandleForWriting.close()
        }
        inputWriteHandle = nil
    }

    private func startReading(_ descriptor: Int32, onCancel: @escaping @Sendable () -> Void) {
        let source = DispatchSource.makeReadSource(fileDescriptor: descriptor, queue: .main)
        source.setEventHandler { [weak self, weak source] in
            MainActor.assumeIsolated {
                guard let self else { source?.cancel(); return }
                self.readAvailable(descriptor)
            }
        }
        source.setCancelHandler(handler: onCancel)
        readSource = source
        source.resume()
    }

    private func readAvailable(_ descriptor: Int32) {
        guard !isClosed, readSource != nil else { return }
        var chunk = [UInt8](repeating: 0, count: 65536)
        let n = Darwin.read(descriptor, &chunk, chunk.count)
        if n > 0 {
            append(Data(chunk[0..<n]))
        } else if n == 0 || (errno != EINTR && errno != EAGAIN) {
            // End of file stays readable forever; stop watching.
            readSource?.cancel()
            readSource = nil
        }
    }

    private func connectSocket(path: String) async {
        let deadline = Date().addingTimeInterval(15)

        while !isClosed, Date() < deadline, !Task.isCancelled {
            let candidate = socket(AF_UNIX, SOCK_STREAM, 0)
            guard candidate >= 0 else { break }

            SocketUtilities.setCloseOnExec(candidate)
            SocketUtilities.setNoSigPipe(candidate)
            // A guest that stops reading must not block the main actor.
            SocketUtilities.setTimeout(candidate, option: SO_SNDTIMEO, seconds: 1)

            if SocketUtilities.connect(candidate, toUnixPath: path) {
                if isClosed {
                    Darwin.close(candidate)
                    return
                }
                // Writes go through a duplicate descriptor so closing/reading are independent.
                let duplicated = fcntl(candidate, F_DUPFD_CLOEXEC, 0)
                inputWriteHandle = duplicated >= 0
                    ? FileHandle(fileDescriptor: duplicated, closeOnDealloc: true)
                    : nil
                startReading(candidate) {
                    Darwin.close(candidate)
                }
                return
            }

            Darwin.close(candidate)
            try? await Task.sleep(for: .milliseconds(100))
        }
    }

    private func append(_ data: Data) {
        undecoded.append(data)
        let length = Self.completeUTF8Length(of: undecoded)
        guard length > 0 else { return }
        output += String(decoding: undecoded.prefix(length), as: UTF8.self)
        undecoded = Data(undecoded.dropFirst(length))

        let maximumBytes = 200_000
        if output.utf8.count > maximumBytes {
            var tail = output.utf8.suffix(maximumBytes / 2)
            // Do not start in the middle of a character.
            tail = tail.drop { $0 & 0xC0 == 0x80 }
            output = String(decoding: tail, as: UTF8.self)
        }
    }

    /// Length of the prefix of `data` that does not end inside a UTF-8 sequence.
    nonisolated static func completeUTF8Length(of data: Data) -> Int {
        for back in 1..<4 where back <= data.count {
            let byte = data[data.endIndex - back]
            if byte & 0xC0 == 0x80 { continue } // continuation byte
            let expected = byte >= 0xF0 ? 4 : byte >= 0xE0 ? 3 : byte >= 0xC0 ? 2 : 1
            return expected > back ? data.count - back : data.count
        }
        return data.count
    }
}
