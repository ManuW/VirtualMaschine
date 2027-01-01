import Foundation
import Darwin

/// Checks that only trusted users can change where the daemon creates its sockets.
public enum StateDirectory {
    // Groups whose members are root-equivalent or system services: wheel, daemon, admin.
    // /var/run is group-writable by `daemon`.
    private static let trustedGroups: Set<gid_t> = [0, 1, 80]

    /// `path` must be owned by root (or `trustedUID`) and not be group/other-writable, and
    /// no untrusted user may be able to replace any directory or symlink leading to it.
    public static func validate(path: String, trustedUID: uid_t = 0) throws {
        guard path.hasPrefix("/") else { throw ConfigError("stateDir must be an absolute path: \(path)") }
        guard let resolved = realpath(path, nil) else {
            throw ConfigError("stateDir \(path): \(String(cString: strerror(errno)))")
        }
        defer { free(resolved) }
        let target = String(cString: resolved)

        // Both spellings: the given path may run through symlinks.
        for candidate in [path, target] {
            var prefix = ""
            for component in candidate.split(separator: "/") {
                prefix += "/\(component)"
                var info = stat()
                guard lstat(prefix, &info) == 0 else {
                    throw ConfigError("stateDir \(prefix): \(String(cString: strerror(errno)))")
                }
                guard info.st_uid == 0 || info.st_uid == trustedUID else {
                    throw ConfigError("unsafe stateDir: \(prefix) is not owned by root")
                }
                if (info.st_mode & S_IFMT) == S_IFLNK { continue }
                let otherWritable = info.st_mode & S_IWOTH != 0
                let groupWritable = info.st_mode & S_IWGRP != 0 && !trustedGroups.contains(info.st_gid)
                let sticky = info.st_mode & S_ISVTX != 0
                if (otherWritable || groupWritable) && !sticky {
                    throw ConfigError("unsafe stateDir: \(prefix) is writable by other users")
                }
            }
        }

        var info = stat()
        guard stat(target, &info) == 0, (info.st_mode & S_IFMT) == S_IFDIR else {
            throw ConfigError("stateDir is not a directory: \(path)")
        }
        guard info.st_mode & (S_IWGRP | S_IWOTH) == 0 else {
            throw ConfigError("unsafe stateDir: \(path) must not be group/other-writable (chmod 755)")
        }
    }
}

/// Exclusive `flock` held for the lifetime of the object; prevents a second daemon instance.
public final class InstanceLock {
    private let fd: Int32

    public init(path: String) throws {
        let fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw ConfigError("open \(path): \(String(cString: strerror(errno)))") }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else {
            close(fd)
            throw ConfigError("another vmnetd instance is running (lock \(path) is held)")
        }
        self.fd = fd
    }

    deinit {
        close(fd)
    }
}
