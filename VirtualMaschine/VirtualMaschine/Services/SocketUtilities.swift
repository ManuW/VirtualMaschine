//
//  SocketUtilities.swift
//  VirtualMaschine
//

import Foundation
import Darwin

/// Small helpers for the Unix domain sockets used by QMP, consoles, vmnetd and isolated networks.
nonisolated enum SocketUtilities {
    static func errnoString() -> String { String(cString: strerror(errno)) }

    /// Marks a descriptor close-on-exec so child processes (QEMU) never inherit it.
    static func setCloseOnExec(_ fd: Int32) {
        if fcntl(fd, F_SETFD, FD_CLOEXEC) != 0 {
            NSLog("FD_CLOEXEC failed for fd %d: %@", fd, errnoString())
        }
    }

    static func setNonBlocking(_ fd: Int32) {
        let flags = fcntl(fd, F_GETFL, 0)
        if flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0 {
            NSLog("O_NONBLOCK failed for fd %d: %@", fd, errnoString())
        }
    }

    static func setOption(_ fd: Int32, _ name: Int32, _ value: Int32) {
        var value = value
        if setsockopt(fd, SOL_SOCKET, name, &value, socklen_t(MemoryLayout<Int32>.size)) != 0 {
            NSLog("setsockopt(%d) failed for fd %d: %@", name, fd, errnoString())
        }
    }

    /// Writes to a closed peer must fail with EPIPE instead of terminating the process.
    static func setNoSigPipe(_ fd: Int32) {
        setOption(fd, SO_NOSIGPIPE, 1)
    }

    /// `option` is `SO_SNDTIMEO` or `SO_RCVTIMEO`.
    static func setTimeout(_ fd: Int32, option: Int32, seconds: TimeInterval) {
        var value = timeval(
            tv_sec: Int(seconds),
            tv_usec: Int32((seconds - seconds.rounded(.down)) * 1_000_000)
        )
        if setsockopt(fd, SOL_SOCKET, option, &value, socklen_t(MemoryLayout<timeval>.size)) != 0 {
            NSLog("setsockopt(%d) timeout failed for fd %d: %@", option, fd, errnoString())
        }
    }

    /// Buffer sizes for datagram sockets carrying Ethernet frames. Virtualization.framework
    /// recommends a receive buffer of at least two, ideally four, times the send buffer.
    static func tuneDatagramBuffers(_ fd: Int32) {
        setOption(fd, SO_SNDBUF, 1024 * 1024)
        setOption(fd, SO_RCVBUF, 4 * 1024 * 1024)
    }

    /// Calls `body` with a `sockaddr` for `path`. Returns `nil` if the path does not fit into `sun_path`.
    static func withUnixAddress<T>(_ path: String, _ body: (UnsafePointer<sockaddr>, socklen_t) -> T) -> T? {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(path.utf8CString)
        guard pathBytes.count <= MemoryLayout.size(ofValue: address.sun_path) else { return nil }
        withUnsafeMutableBytes(of: &address.sun_path) { raw in
            for (index, byte) in pathBytes.enumerated() {
                raw[index] = UInt8(bitPattern: byte)
            }
        }
        return withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPointer in
                body(sockaddrPointer, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
    }

    /// Connects `fd` to the Unix socket at `path`. `errno` describes a failure.
    static func connect(_ fd: Int32, toUnixPath path: String) -> Bool {
        guard let result = withUnixAddress(path, { Darwin.connect(fd, $0, $1) }) else {
            errno = ENAMETOOLONG
            return false
        }
        return result == 0
    }
}
