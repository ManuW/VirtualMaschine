import Foundation
import Darwin

/// Small helpers for Unix domain sockets, shared by vmnetd and vmnetctl.
public enum UnixSocket {
    /// Fills a `sockaddr_un` for `path`, or returns nil if the path is too long.
    public static func address(path: String) -> sockaddr_un? {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        // Keep one byte for the terminating NUL (the struct is zero-initialized).
        guard bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else { return nil }
        withUnsafeMutableBytes(of: &addr.sun_path) { $0.copyBytes(from: bytes) }
        return addr
    }

    public static func withSockAddr<R>(_ addr: sockaddr_un, _ body: (UnsafePointer<sockaddr>, socklen_t) -> R) -> R {
        var addr = addr
        return withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                body($0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
    }

    /// Connects a stream socket to `path`. On failure returns the errno.
    public static func connect(path: String) -> Result<Int32, POSIXError> {
        guard let addr = address(path: path) else { return .failure(POSIXError(.ENAMETOOLONG)) }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return .failure(POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)) }
        guard withSockAddr(addr, { Darwin.connect(fd, $0, $1) }) == 0 else {
            let e = errno
            close(fd)
            return .failure(POSIXError(POSIXErrorCode(rawValue: e) ?? .EIO))
        }
        return .success(fd)
    }

    @discardableResult
    public static func setNonBlocking(_ fd: Int32) -> Bool {
        let flags = fcntl(fd, F_GETFL)
        return flags != -1 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) != -1
    }

    public static func disableSIGPIPE(_ fd: Int32) {
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
    }

    public static func socketType(_ fd: Int32) -> Int32? {
        var type: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) == 0 else { return nil }
        return type
    }

    /// False once the other end of a connected socket is gone. For Unix datagram sockets
    /// this is the only passive way to notice it: kqueue does not report the peer closing.
    public static func hasPeer(_ fd: Int32) -> Bool {
        var addr = sockaddr_storage()
        var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
        return withUnsafeMutablePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { getpeername(fd, $0, &len) == 0 }
        }
    }

    /// True for a connected `AF_UNIX`/`SOCK_DGRAM` socket, as required for `attach`.
    public static func isConnectedUnixDatagram(_ fd: Int32) -> Bool {
        guard socketType(fd) == SOCK_DGRAM else { return false }
        var addr = sockaddr_storage()
        var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let isUnix = withUnsafeMutablePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &len) == 0 && $0.pointee.sa_family == sa_family_t(AF_UNIX)
            }
        }
        return isUnix && hasPeer(fd)
    }

    /// Effective uid of the process at the other end of a stream socket.
    public static func peerUID(_ fd: Int32) -> uid_t? {
        var uid: uid_t = 0
        var gid: gid_t = 0
        return getpeereid(fd, &uid, &gid) == 0 ? uid : nil
    }
}
