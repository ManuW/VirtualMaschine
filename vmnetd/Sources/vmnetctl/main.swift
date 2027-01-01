import Foundation
import Darwin
import VMNetCore

enum CLIError: Error, CustomStringConvertible {
    case message(String)
    case posix(String, Int32)
    var description: String {
        switch self {
        case .message(let m): return m
        case .posix(let op, let e): return "\(op): \(String(cString: strerror(e))) (\(e))"
        }
    }
}

func usage() -> String {
    """
    Usage: vmnetctl <command> [options]

    Commands:
      status    [--name <n>] [--state-dir <dir>] [--json]
      clients   [--name <n>] [--state-dir <dir>] [--json]
      leases    [--name <n>] [--state-dir <dir>] [--json]
      neighbors [--name <n>] [--state-dir <dir>] [--json]
      networks  [--state-dir <dir>]
      config get   [--name <n>] [--state-dir <dir>] [--json]
      config patch [--name <n>] [--state-dir <dir>] (--json <obj> | --file <path>)
      shutdown  [--name <n>] [--state-dir <dir>]
      exec      [--name <n>] [--state-dir <dir>] -- <command> [args...]
      ping      [--name <n>] [--state-dir <dir>]
      version   [--name <n>] [--state-dir <dir>] [--json]
      install-daemon   [--name <n>] [--mode <m>] [--interface <if>] [--subnet <ip>] [--mask <ip>]
                       [--gateway <ip>] [--dhcp-end <ip>] [--dhcp <vmnet|off>] [--socket-group <g>]
                       [--state-dir <dir>] [--prefix </opt/vmnetd>] [--config <path>] [--force]
      uninstall-daemon [--name <n>]

    'shutdown' and 'config patch' require root (sudo).
    'install-daemon' keeps an existing config file unless --force is given.

    Defaults:
      --name hostonly
      --state-dir /var/run/vmnetd
    """
}

struct Options {
    var command: String = ""
    var subcommand: String? = nil
    var name: String = "hostonly"
    var stateDir: String = "/var/run/vmnetd"
    var json: Bool = false
    var jsonPayload: String? = nil
    var filePath: String? = nil
    var execArgs: [String] = []
}

struct ExtraOptions {
    /// Options handed on to the installed daemon's config.
    var daemonOptions: [String] = []
    var prefix: String = "/opt/vmnetd"
    var configPath: String? = nil
    var force = false
}

func parse() throws -> (Options, ExtraOptions) {
    var args = Array(CommandLine.arguments.dropFirst())
    guard !args.isEmpty else { throw CLIError.message(usage()) }
    var opt = Options()
    var extra = ExtraOptions()
    opt.command = args.removeFirst()
    if opt.command == "-h" || opt.command == "--help" {
        print(usage()); exit(0)
    }

    // support "config get/patch" as two-word command
    if opt.command == "config", let first = args.first, !first.hasPrefix("-") {
        opt.subcommand = first
        args.removeFirst()
    }

    var i = 0
    while i < args.count {
        let a = args[i]
        if a == "--" {
            opt.execArgs = Array(args.dropFirst(i + 1))
            break
        }
        switch a {
        case "--name":
            guard i + 1 < args.count else { throw CLIError.message("missing --name") }
            opt.name = args[i+1]; i += 2
        case "--state-dir":
            guard i + 1 < args.count else { throw CLIError.message("missing --state-dir") }
            opt.stateDir = args[i+1]
            extra.daemonOptions += [a, args[i+1]]
            i += 2
        case "--json":
            // for config patch, --json <payload>; otherwise output flag
            if opt.command == "config" && opt.subcommand == "patch" && i + 1 < args.count && !args[i+1].hasPrefix("--") {
                opt.jsonPayload = args[i+1]; i += 2
            } else {
                opt.json = true; i += 1
            }
        case "--file":
            guard i + 1 < args.count else { throw CLIError.message("missing --file") }
            opt.filePath = args[i+1]; i += 2
        case "--mode", "--interface", "--subnet", "--mask", "--gateway", "--dhcp-end", "--dhcp", "--socket-group":
            guard i + 1 < args.count else { throw CLIError.message("missing \(a)") }
            extra.daemonOptions += [a, args[i+1]]
            i += 2
        case "--prefix":
            guard i + 1 < args.count else { throw CLIError.message("missing --prefix") }
            extra.prefix = args[i+1]; i += 2
        case "--force":
            extra.force = true; i += 1
        case "--config":
            guard i + 1 < args.count else { throw CLIError.message("missing --config") }
            extra.configPath = args[i+1]; i += 2
        case "-h", "--help":
            print(usage()); exit(0)
        default:
            if opt.command == "exec" {
                opt.execArgs = Array(args.dropFirst(i))
                i = args.count
            } else {
                throw CLIError.message("unknown argument: \(a)\n\n\(usage())")
            }
        }
    }
    return (opt, extra)
}

let responseTimeoutSeconds = 10

func connectUnix(path: String) throws -> Int32 {
    switch UnixSocket.connect(path: path) {
    case .success(let fd):
        return fd
    case .failure(let error):
        throw CLIError.posix("connect(\(path))", error.code.rawValue)
    }
}

func sendJSONLine(fd: Int32, obj: [String: Any]) throws {
    var data = try JSONSerialization.data(withJSONObject: obj, options: [])
    data.append(0x0A)
    var offset = 0
    while offset < data.count {
        let written = data.withUnsafeBytes { raw in
            Darwin.write(fd, raw.baseAddress! + offset, raw.count - offset)
        }
        if written > 0 {
            offset += written
        } else if errno != EINTR {
            throw CLIError.posix("write", errno)
        }
    }
}

func readJSONLine(fd: Int32) throws -> [String: Any] {
    var buffer = Data()
    var tmp = [UInt8](repeating: 0, count: 4096)
    while true {
        let n = read(fd, &tmp, tmp.count)
        if n > 0 {
            buffer.append(tmp, count: n)
            if let nl = buffer.firstIndex(of: 0x0A) {
                let line = buffer.prefix(upTo: nl)
                guard let obj = try JSONSerialization.jsonObject(with: Data(line)) as? [String: Any] else {
                    throw CLIError.message("invalid JSON response")
                }
                return obj
            }
        } else if n == 0 {
            throw CLIError.message("connection closed")
        } else if errno == EINTR {
            continue
        } else if errno == EAGAIN {
            throw CLIError.message("timed out waiting for vmnetd")
        } else {
            throw CLIError.posix("read", errno)
        }
    }
}

func printJSON(_ obj: Any) {
    if let data = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys]),
       let s = String(data: data, encoding: .utf8) {
        print(s)
    } else {
        print("\(obj)")
    }
}

func anyToUInt64(_ v: Any?) -> UInt64 {
    switch v {
    case let n as UInt64: return n
    case let n as Int: return n >= 0 ? UInt64(n) : 0
    case let n as Double: return n >= 0 ? UInt64(n) : 0
    case let n as NSNumber: return n.uint64Value
    default: return 0
    }
}

func formatBps(_ bytesPerSec: UInt64) -> String {
    let b = Double(bytesPerSec)
    if b >= 1024 * 1024 {
        return String(format: "%.2f MB/s", b / (1024 * 1024))
    } else if b >= 1024 {
        return String(format: "%.1f KB/s", b / 1024)
    } else {
        return "\(bytesPerSec) B/s"
    }
}

func sendControlRequest(_ opt: Options, request: [String: Any]) throws -> [String: Any] {
    let controlPath = "\(opt.stateDir)/\(opt.name).ctl.sock"
    let fd = try connectUnix(path: controlPath)
    defer { close(fd) }
    UnixSocket.disableSIGPIPE(fd)
    var timeout = timeval(tv_sec: responseTimeoutSeconds, tv_usec: 0)
    for option in [SO_RCVTIMEO, SO_SNDTIMEO] {
        setsockopt(fd, SOL_SOCKET, option, &timeout, socklen_t(MemoryLayout<timeval>.size))
    }
    try sendJSONLine(fd: fd, obj: request)
    return try readJSONLine(fd: fd)
}

func runControlCommand(_ opt: Options, cmd: String, extra: [String: Any] = [:]) throws {
    var req: [String: Any] = ["cmd": cmd]
    for (k,v) in extra { req[k] = v }
    let resp = try sendControlRequest(opt, request: req)
    if resp["code"] as? String == "permission_denied" {
        if opt.json { printJSON(resp) }
        fputs("error: '\(cmd)' requires root, use sudo\n", stderr)
        exit(1)
    }
    if opt.json {
        printJSON(resp)
    } else {
        if let ok = resp["ok"] as? Bool, !ok {
            let err = resp["error"] as? String ?? "unknown error"
            fputs("error: \(err)\n", stderr)
            exit(1)
        }
        printHuman(cmd: cmd, resp: resp)
    }
}

func printHuman(cmd: String, resp: [String: Any]) {
    switch cmd {
    case "status":
        let keys = ["name","version","protocol_version","mode","subnet","mask","gateway","dhcp_end","dhcp","dhcp_mode","dhcp_v4_active","dhcp_v6_active","ra_active","data_socket","control_socket","config_path","state_dir","vmnet_mac","vmnet_start_address","vmnet_end_address","vmnet_subnet_mask","max_packet_size","mtu","vmnet_write_errors","vmnet_oversize_drops","client_count","uptime_seconds"]
        for k in keys {
            if let v = resp[k] { print("\(k): \(v)") }
        }
    case "clients":
        if let clients = resp["clients"] as? [[String: Any]] {
            if clients.isEmpty { print("(no clients)"); return }
            for c in clients {
                let id = c["id"] ?? "?"
                let role = c["role"] ?? "?"
                let name = c["name"] ?? "?"
                let fd = c["fd"] ?? "?"
                let rxP = c["receivedPackets"] ?? "0"
                let txP = c["sentPackets"] ?? "0"
                let rxB = c["receivedBytes"] ?? "0"
                let txB = c["sentBytes"] ?? "0"
                let drop = c["droppedPackets"] ?? "0"
                let rxBps = anyToUInt64(c["rxBps1m"])
                let txBps = anyToUInt64(c["txBps1m"])
                let hist = (c["throughputHistory1m"] as? [Any])?.count ?? 0
                let macs = (c["macs"] as? [String] ?? []).joined(separator: ",")
                print("- \(name) role=\(role) id=\(id) macs=\(macs.isEmpty ? "-" : macs) fd=\(fd) rx_pkts=\(rxP) rx_bytes=\(rxB) tx_pkts=\(txP) tx_bytes=\(txB) dropped=\(drop) rx_1m=\(formatBps(rxBps)) tx_1m=\(formatBps(txBps)) history_1m=\(hist)min")
            }
        } else {
            printJSON(resp)
        }
    case "neighbors":
        if let ns = resp["neighbors"] as? [[String: Any]] {
            if ns.isEmpty { print("(no neighbors)"); return }
            for n in ns {
                print("- mac=\(n["mac"] ?? "?") client=\(n["clientName"] ?? "?") lastSeen=\(n["lastSeen"] ?? "?")")
            }
        } else {
            printJSON(resp)
        }
    case "config.get":
        if let cfg = resp["config"] {
            printJSON(cfg)
        } else {
            printJSON(resp)
        }
    case "config.patch", "config.set":
        if let restart = resp["restart_required"] as? Bool, restart {
            print("config saved (restart required)")
        }
        for warning in resp["warnings"] as? [String] ?? [] {
            print("warning: \(warning)")
        }
        if let path = resp["config_path"] as? String {
            print("config_path: \(path)")
        }
        if let cfg = resp["config"] {
            printJSON(cfg)
        }
    case "leases.list":
        if let leases = resp["leases"] as? [[String: Any]] {
            if leases.isEmpty { print("(no observed leases)") } else {
                print("Observed:")
                for l in leases {
                    print("- mac=\(l["mac"] ?? "?") ipv4=\(l["ipv4"] ?? "[]") ipv6=\(l["ipv6"] ?? "[]") hostname=\(l["hostname"] ?? "-") source=\(l["sources"] ?? l["source"] ?? "?")")
                }
            }
        }
    default:
        printJSON(resp)
    }
}

func runExec(_ opt: Options) throws {
    guard !opt.execArgs.isEmpty else {
        throw CLIError.message("exec requires a command after --\n\n\(usage())")
    }
    let dataPath = "\(opt.stateDir)/\(opt.name).sock"
    let fd = try connectUnix(path: dataPath)
    // Move socket to fd 3 (like socket_vmnet_client)
    if fd != 3 {
        if dup2(fd, 3) < 0 {
            let e = errno; close(fd); throw CLIError.posix("dup2", e)
        }
        close(fd)
    }
    // Ensure fd 3 stays open across exec (clear CLOEXEC)
    let flags = fcntl(3, F_GETFD)
    if flags >= 0 {
        _ = fcntl(3, F_SETFD, flags & ~FD_CLOEXEC)
    }

    let argv = opt.execArgs
    var cargs: [UnsafeMutablePointer<CChar>?] = argv.map { strdup($0) }
    cargs.append(nil)
    defer { for p in cargs where p != nil { free(p) } }

    execvp(argv[0], cargs)
    let e = errno
    throw CLIError.posix("execvp(\(argv[0]))", e)
}

func listNetworks(stateDir: String) {
    let fm = FileManager.default
    guard let items = try? fm.contentsOfDirectory(atPath: stateDir) else {
        print("(no state dir: \(stateDir))")
        return
    }
    let socks = items.filter { $0.hasSuffix(".ctl.sock") }
    if socks.isEmpty { print("(no networks)"); return }
    for s in socks.sorted() {
        let name = String(s.dropLast(".ctl.sock".count))
        let path = "\(stateDir)/\(s)"
        let status: String
        switch UnixSocket.connect(path: path) {
        case .success(let fd):
            close(fd)
            status = "running"
        case .failure(let error) where error.code == .ECONNREFUSED:
            status = "stale, daemon not running"
        case .failure(let error) where error.code == .EACCES || error.code == .EPERM:
            status = "unknown, no permission"
        case .failure(let error):
            status = "unknown, \(String(cString: strerror(error.code.rawValue)))"
        }
        print("- \(name) (ctl: \(path)) [\(status)]")
    }
}

func defaultConfigPath(name: String) -> String {
    "/var/lib/vmnetd/\(name)/config.json"
}

func run(_ cmd: String, _ args: [String]) throws {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: cmd)
    p.arguments = args
    try p.run()
    p.waitUntilExit()
    if p.terminationStatus != 0 {
        throw CLIError.message("\(cmd) \(args.joined(separator: " ")) failed with exit code \(p.terminationStatus)")
    }
}

func launchctl(_ args: [String], quiet: Bool = false) throws -> Int32 {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
    p.arguments = args
    if quiet {
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
    }
    try p.run()
    p.waitUntilExit()
    return p.terminationStatus
}

func installDaemon(opt: Options, extra: ExtraOptions) throws {
    let label = "dev.ai.mawe.vmnetd.\(opt.name)"
    let plistPath = "/Library/LaunchDaemons/\(label).plist"
    let configPath = URL(fileURLWithPath: extra.configPath ?? defaultConfigPath(name: opt.name)).path
    let prefix = URL(fileURLWithPath: extra.prefix).path

    let resolved = try InstallConfig.resolve(name: opt.name, options: extra.daemonOptions, configPath: configPath, force: extra.force)
    for warning in resolved.warnings { fputs("warning: \(warning)\n", stderr) }
    if resolved.write {
        try resolved.config.save(to: URL(fileURLWithPath: configPath))
    }

    let content = try LaunchDaemonPlist.data(label: label, prefix: prefix, configPath: configPath)
    try FileManager.default.createDirectory(atPath: "/var/log/vmnetd", withIntermediateDirectories: true)
    try content.write(to: URL(fileURLWithPath: plistPath), options: .atomic)
    try run("/bin/chmod", ["644", plistPath])
    try run("/usr/sbin/chown", ["root:wheel", plistPath])
    // Unload a previously loaded job, otherwise launchd keeps its old definition.
    _ = try launchctl(["bootout", "system/\(label)"], quiet: true)
    try run("/bin/launchctl", ["enable", "system/\(label)"])
    // bootout finishes asynchronously, so bootstrap may need a few attempts.
    var attempts = 0
    while try launchctl(["bootstrap", "system", plistPath], quiet: attempts < 9) != 0 {
        attempts += 1
        guard attempts < 10 else { throw CLIError.message("launchctl bootstrap system \(plistPath) failed") }
        usleep(500_000)
    }
    print("Installed and started \(label)")
    print("Plist: \(plistPath)")
    print("Config: \(configPath)\(resolved.write ? "" : " (existing, kept)")")
}

func uninstallDaemon(opt: Options) throws {
    let label = "dev.ai.mawe.vmnetd.\(opt.name)"
    let plistPath = "/Library/LaunchDaemons/\(label).plist"
    let boot = Process()
    boot.executableURL = URL(fileURLWithPath: "/bin/launchctl")
    boot.arguments = ["bootout", "system/\(label)"]
    try? boot.run(); boot.waitUntilExit()
    if FileManager.default.fileExists(atPath: plistPath) {
        try FileManager.default.removeItem(atPath: plistPath)
        print("Removed \(plistPath)")
    } else {
        print("Plist not found: \(plistPath)")
    }
    print("Uninstalled \(label)")
}

func loadPatchObject(_ opt: Options) throws -> [String: Any] {
    let data: Data
    if let filePath = opt.filePath {
        data = try Data(contentsOf: URL(fileURLWithPath: filePath))
    } else if let jsonPayload = opt.jsonPayload {
        data = Data(jsonPayload.utf8)
    } else {
        throw CLIError.message("config patch requires --file <path> or --json <object>")
    }
    let obj = try JSONSerialization.jsonObject(with: data)
    guard let dict = obj as? [String: Any] else {
        throw CLIError.message("config patch payload must be a JSON object")
    }
    return dict
}

do {
    let (opt, extra) = try parse()
    switch opt.command {
    case "status":
        try runControlCommand(opt, cmd: "status")
    case "clients":
        try runControlCommand(opt, cmd: "clients")
    case "leases":
        try runControlCommand(opt, cmd: "leases.list")
    case "neighbors":
        try runControlCommand(opt, cmd: "neighbors")
    case "stats":
        try runControlCommand(opt, cmd: "stats")
    case "ping":
        try runControlCommand(opt, cmd: "ping")
    case "version":
        try runControlCommand(opt, cmd: "version")
    case "shutdown":
        try runControlCommand(opt, cmd: "shutdown")
    case "networks":
        listNetworks(stateDir: opt.stateDir)
    case "config":
        switch opt.subcommand {
        case "get", nil:
            try runControlCommand(opt, cmd: "config.get")
        case "patch", "set":
            let patch = try loadPatchObject(opt)
            try runControlCommand(opt, cmd: "config.patch", extra: ["config": patch])
        default:
            throw CLIError.message("unknown config subcommand: \(opt.subcommand ?? "")\n\n\(usage())")
        }
    case "exec":
        try runExec(opt)
    case "install-daemon":
        try installDaemon(opt: opt, extra: extra)
    case "uninstall-daemon":
        try uninstallDaemon(opt: opt)
    case "help", "-h", "--help":
        print(usage())
    default:
        fputs("unknown command: \(opt.command)\n\n\(usage())\n", stderr)
        exit(1)
    }
} catch {
    fputs("error: \(error)\n", stderr)
    exit(1)
}
