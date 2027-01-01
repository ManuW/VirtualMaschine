//
//  QEMUProcessSupervisor.swift
//  VirtualMaschine
//

import Foundation
import Darwin

/// Finds and stops QEMU processes, including ones left behind by a crashed or killed app.
///
/// A process counts as the QEMU of a virtual machine only if the PID from the VM's pidfile
/// belongs to a `qemu-system-*` executable that was started with exactly that pidfile.
nonisolated enum QEMUProcessSupervisor {
    static let pidFileName = "qemu.pid"

    struct RunningProcess: Sendable, Equatable {
        let pid: pid_t
        /// The process that started it is gone (it was re-parented to launchd).
        let isOrphaned: Bool
    }

    static func runningProcess(in directory: URL) -> RunningProcess? {
        let pidFile = pidFileURL(in: directory)
        guard let pid = recordedPID(in: pidFile),
              pid > 1,
              isQEMU(pid: pid, pidFilePath: pidFile.path),
              let parent = parentPID(of: pid) else { return nil }
        return RunningProcess(pid: pid, isOrphaned: parent == 1)
    }

    /// Sends SIGTERM, then SIGKILL after `grace`. Returns whether the process is gone.
    @discardableResult
    @concurrent
    static func terminate(_ running: RunningProcess, in directory: URL, grace: Duration = .seconds(2)) async -> Bool {
        let pidFile = pidFileURL(in: directory)
        for signal in [SIGTERM, SIGKILL] {
            // Re-check the identity each time: the PID may have been reused meanwhile.
            guard isQEMU(pid: running.pid, pidFilePath: pidFile.path) else { break }
            kill(running.pid, signal)
            let deadline = ContinuousClock.now + grace
            while ContinuousClock.now < deadline, isQEMU(pid: running.pid, pidFilePath: pidFile.path) {
                try? await Task.sleep(for: .milliseconds(50))
            }
        }
        guard !isQEMU(pid: running.pid, pidFilePath: pidFile.path) else { return false }
        // A new QEMU may already have written its own PID.
        if recordedPID(in: pidFile) == running.pid {
            try? FileManager.default.removeItem(at: pidFile)
        }
        return true
    }

    static func pidFileURL(in directory: URL) -> URL {
        directory.standardizedFileURL.appending(path: pidFileName)
    }

    private static func recordedPID(in pidFile: URL) -> pid_t? {
        guard let text = try? String(contentsOf: pidFile, encoding: .utf8) else { return nil }
        return pid_t(text.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    private static func isQEMU(pid: pid_t, pidFilePath: String) -> Bool {
        var path = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        guard proc_pidpath(pid, &path, UInt32(path.count)) > 0 else { return false }
        let executable = String(decoding: path.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        guard (executable as NSString).lastPathComponent.hasPrefix("qemu-system-") else { return false }
        let arguments = arguments(of: pid)
        return zip(arguments, arguments.dropFirst()).contains { $0 == "-pidfile" && $1 == pidFilePath }
    }

    /// `KERN_PROCARGS2`: argc, the executable path, NUL padding, then the NUL terminated arguments.
    private static func arguments(of pid: pid_t) -> [String] {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else { return [] }
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 3, &buffer, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else { return [] }
        let count = buffer.withUnsafeBytes { Int($0.loadUnaligned(as: Int32.self)) }

        var rest = buffer[MemoryLayout<Int32>.size..<size].drop { $0 != 0 }.drop { $0 == 0 }
        var result: [String] = []
        while result.count < count, !rest.isEmpty {
            let argument = rest.prefix { $0 != 0 }
            result.append(String(decoding: argument, as: UTF8.self))
            rest = rest.dropFirst(argument.count + 1)
        }
        return result
    }

    private static func parentPID(of pid: pid_t) -> pid_t? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        return pid_t(info.pbi_ppid)
    }
}
