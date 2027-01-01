//
//  VMNetdClient.swift
//  VirtualMaschine
//

import Foundation
import Darwin

/// Attaches a Virtualization.framework network interface to a vmnetd daemon.
nonisolated enum VMNetdClient {
    static let defaultTimeout: TimeInterval = 5
    private static let maximumResponseBytes = 64 * 1024

    /// Attaches off the caller's actor. The keys of the request are returned unchanged.
    @concurrent
    static func attach(controlSocketPaths: [Int: String], vmName: String) async throws -> [Int: FileHandle] {
        var handles: [Int: FileHandle] = [:]
        for (key, path) in controlSocketPaths {
            let fd = try attach(controlSocketPath: path, vmName: vmName)
            handles[key] = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        }
        return handles
    }

    /// Blocks for at most about `timeout` per socket operation.
    ///
    /// Returns the datagram descriptor for `VZFileHandleNetworkDeviceAttachment`, owned by the caller.
    static func attach(controlSocketPath: String, vmName: String, timeout: TimeInterval = defaultTimeout) throws -> Int32 {
        guard FileManager.default.fileExists(atPath: controlSocketPath) else {
            throw VMConfigurationBuilderError.vmnetdSocketNotFound(controlSocketPath)
        }

        // Datagram socket pair for VZ <-> vmnetd.
        var fds: [Int32] = [0, 0]
        guard socketpair(AF_UNIX, SOCK_DGRAM, 0, &fds) == 0 else {
            throw VMConfigurationBuilderError.vmnetdAttachFailed("socketpair failed: \(SocketUtilities.errnoString())")
        }
        let appFD = fds[0]
        let daemonFD = fds[1]
        for fd in fds {
            SocketUtilities.setCloseOnExec(fd)
            SocketUtilities.setNoSigPipe(fd)
            SocketUtilities.tuneDatagramBuffers(fd)
        }

        var succeeded = false
        var daemonFDOpen = true
        defer {
            if daemonFDOpen { close(daemonFD) }
            if !succeeded { close(appFD) }
        }

        let cfd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard cfd >= 0 else {
            throw VMConfigurationBuilderError.vmnetdAttachFailed("socket() failed: \(SocketUtilities.errnoString())")
        }
        defer { close(cfd) }
        SocketUtilities.setCloseOnExec(cfd)
        SocketUtilities.setNoSigPipe(cfd)
        SocketUtilities.setTimeout(cfd, option: SO_SNDTIMEO, seconds: timeout)
        SocketUtilities.setTimeout(cfd, option: SO_RCVTIMEO, seconds: timeout)

        guard SocketUtilities.connect(cfd, toUnixPath: controlSocketPath) else {
            throw VMConfigurationBuilderError.vmnetdConnectionFailed(controlSocketPath, SocketUtilities.errnoString())
        }

        let request: [String: Any] = ["cmd": "attach", "name": vmName, "role": "vz"]
        guard var line = try? JSONSerialization.data(withJSONObject: request) else {
            throw VMConfigurationBuilderError.vmnetdAttachFailed("failed to encode attach request")
        }
        line.append(0x0A)
        try send(line, passing: daemonFD, to: cfd)

        // We can close our copy of daemonFD after sending.
        close(daemonFD)
        daemonFDOpen = false

        let response = try readResponse(from: cfd, timeout: timeout)
        guard let ok = response["ok"] as? Bool, ok else {
            throw VMConfigurationBuilderError.vmnetdAttachFailed(response["error"] as? String ?? "no valid response from vmnetd")
        }

        succeeded = true
        return appFD
    }

    /// Sends `data` with `descriptor` attached as `SCM_RIGHTS` ancillary data.
    private static func send(_ data: Data, passing descriptor: Int32, to socket: Int32) throws {
        var payload = [UInt8](data)
        // Darwin aligns control messages to 4 bytes.
        let headerLength = MemoryLayout<cmsghdr>.size
        let messageLength = headerLength + MemoryLayout<Int32>.size
        var control = [UInt8](repeating: 0, count: messageLength)

        let sent = payload.withUnsafeMutableBytes { payloadBytes in
            control.withUnsafeMutableBytes { controlBytes in
                let header = cmsghdr(cmsg_len: socklen_t(messageLength), cmsg_level: SOL_SOCKET, cmsg_type: SCM_RIGHTS)
                controlBytes.storeBytes(of: header, as: cmsghdr.self)
                controlBytes.storeBytes(of: descriptor, toByteOffset: headerLength, as: Int32.self)

                var iov = iovec(iov_base: payloadBytes.baseAddress, iov_len: payloadBytes.count)
                return withUnsafeMutablePointer(to: &iov) { iovPointer in
                    var message = msghdr()
                    message.msg_iov = iovPointer
                    message.msg_iovlen = 1
                    message.msg_control = controlBytes.baseAddress
                    message.msg_controllen = socklen_t(messageLength)
                    var result = 0
                    repeat {
                        result = sendmsg(socket, &message, 0)
                    } while result < 0 && errno == EINTR
                    return result
                }
            }
        }
        guard sent > 0 else {
            throw VMConfigurationBuilderError.vmnetdAttachFailed("sendmsg failed: \(SocketUtilities.errnoString())")
        }

        // The descriptor travels with the first byte; send any remainder normally.
        var offset = sent
        while offset < payload.count {
            let written = payload.withUnsafeBytes { raw in
                write(socket, raw.baseAddress! + offset, raw.count - offset)
            }
            if written < 0 && errno == EINTR { continue }
            guard written > 0 else {
                throw VMConfigurationBuilderError.vmnetdAttachFailed("write failed: \(SocketUtilities.errnoString())")
            }
            offset += written
        }
    }

    private static func readResponse(from socket: Int32, timeout: TimeInterval) throws -> [String: Any] {
        let deadline = Date().addingTimeInterval(timeout)
        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)
        while buffer.count < maximumResponseBytes && Date() < deadline {
            let n = read(socket, &chunk, chunk.count)
            if n > 0 {
                buffer.append(chunk, count: n)
                if let newline = buffer.firstIndex(of: 0x0A) {
                    let line = Data(buffer.prefix(upTo: newline))
                    guard let response = (try? JSONSerialization.jsonObject(with: line)) as? [String: Any] else { break }
                    return response
                }
            } else if n < 0 && errno == EINTR {
                continue
            } else if n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                throw VMConfigurationBuilderError.vmnetdAttachFailed("vmnetd did not answer in time")
            } else {
                break
            }
        }
        throw VMConfigurationBuilderError.vmnetdAttachFailed("no valid response from vmnetd")
    }
}
