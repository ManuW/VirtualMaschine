import Foundation
import Darwin
import VMNetCore
import CVMNet

enum DaemonError: Error, CustomStringConvertible {
    case message(String)
    case posix(String, Int32)
    case vmnetStartFailed(String)

    var description: String {
        switch self {
        case .message(let m): return m
        case .posix(let op, let code): return "\(op): \(String(cString: strerror(code))) (\(code))"
        case .vmnetStartFailed(let m): return "vmnet start failed: \(m)"
        }
    }
}

nonisolated(unsafe) private let logDateFormatter = ISO8601DateFormatter()

func log(_ msg: String) {
    FileHandle.standardError.write(Data("[\(logDateFormatter.string(from: Date()))] \(msg)\n".utf8))
}

private let logLimiter = RateLimiter()

/// For messages that guests or local users can trigger at will.
func logLimited(_ key: String, _ msg: String) {
    guard let suppressed = logLimiter.admit(key) else { return }
    log(suppressed > 0 ? "\(msg) (\(suppressed) similar messages suppressed)" : msg)
}

func tupleCString<T>(_ tuple: T) -> String {
    withUnsafeBytes(of: tuple) { raw in
        let ptr = raw.bindMemory(to: CChar.self)
        let base = ptr.baseAddress!
        // ensure null-terminated within bounds
        let max = ptr.count
        var len = 0
        while len < max && base[len] != 0 { len += 1 }
        return String(decoding: UnsafeBufferPointer(start: UnsafePointer<UInt8>(OpaquePointer(base)), count: len), as: UTF8.self)
    }
}

private func getGroupID(named name: String) -> gid_t? {
    return name.withCString { cstr in
        if let entry = getgrnam(cstr) {
            return entry.pointee.gr_gid
        }
        return nil
    }
}

private func jsonValue<T: Encodable>(_ value: T) -> Any? {
    guard let data = try? JSONEncoder().encode(value) else { return nil }
    return try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed])
}

extension Optional where Wrapped == String {
    func withOptionalCString<R>(_ body: (UnsafePointer<CChar>?) -> R) -> R {
        switch self {
        case .none:
            return body(nil)
        case .some(let s):
            return s.withCString { body($0) }
        }
    }
}

/// Values reported by vmnet when the interface came up.
private struct VMNetInfo {
    var mac = ""
    var maxPacketSize: UInt64 = 1514
    var startAddress = ""
    var endAddress = ""
    var subnetMask = ""
}

nonisolated(unsafe) private var _signalSources: [DispatchSourceSignal] = []

final class VMNetDaemon: @unchecked Sendable {
    private static let maxClients = 64
    private static let maxControlConnections = 64
    private static let maxControlConnectionsPerUser = 16
    private static let controlIdleTimeout: TimeInterval = 120
    private static let readsPerEvent = 64

    let config: NetworkConfig
    let configPath: String?
    private let startedAt = Date()
    private var vmnet: OpaquePointer?
    private var vmnetInfo = VMNetInfo()
    private let l2Switch: L2Switch
    private let addressObserver = AddressObserver()
    private let queue = DispatchQueue(label: "dev.ai.mawe.vmnetd.main")
    private var instanceLock: InstanceLock?
    private var dataListenFD: Int32 = -1
    private var controlListenFD: Int32 = -1
    private var dataSource: DispatchSourceRead?
    private var controlSource: DispatchSourceRead?
    private var controlConnections: [ObjectIdentifier: ControlConnection] = [:]
    private var throughputTimer: DispatchSourceTimer?
    private var housekeepingTimer: DispatchSourceTimer?
    private var readScratch = [UInt8](repeating: 0, count: QEMUFrameParser.maxFrameLength + 1)
    private var vmnetWriteErrors: UInt64 = 0
    private var vmnetOversizeDrops: UInt64 = 0

    init(config: NetworkConfig, configPath: String? = nil) {
        self.config = config
        self.configPath = configPath
        // In bridged mode the vmnet side is a whole LAN, where addresses may legitimately move.
        l2Switch = L2Switch(protectVMNetMACs: config.mode != .bridged)
        l2Switch.onWarning = { logLimited("switch", $0) }
    }

    func run() throws {
        try prepareStateDir()
        try startVMNet()
        try setupSockets()
        log("vmnetd \(VMNetVersion.daemon) running name=\(config.name) mode=\(config.mode.rawValue) subnet=\(config.subnet)/\(config.mask) gateway=\(config.gateway) dhcp_mode=\(config.dhcpMode.rawValue)")
        log("QEMU socket: \(config.dataSocketPath)")
        log("Control socket: \(config.controlSocketPath)")
        dispatchMain()
    }

    /// Must run before anything is removed from the state directory.
    private func prepareStateDir() throws {
        try FileManager.default.createDirectory(atPath: config.stateDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])
        if geteuid() == 0 {
            try StateDirectory.validate(path: config.stateDir)
        }
        instanceLock = try InstanceLock(path: config.lockFilePath)
        // Also catch instances that don't take the lock.
        if case .success(let fd) = UnixSocket.connect(path: config.controlSocketPath) {
            close(fd)
            throw DaemonError.message("another daemon is already listening on \(config.controlSocketPath)")
        }
    }

    private func startVMNet() throws {
        var cConfig = CVMNetConfig()
        switch config.mode {
        case .hostOnly: cConfig.mode = CVMNetModeHostOnly
        case .shared: cConfig.mode = CVMNetModeShared
        case .bridged: cConfig.mode = CVMNetModeBridged
        }

        let bridge = config.bridgeInterface
        let mask = config.mask
        let gateway = config.gateway
        let dhcpEnd = config.dhcpEnd

        let errSize = 1024
        let errBuf = UnsafeMutablePointer<CChar>.allocate(capacity: errSize)
        defer { errBuf.deallocate() }
        errBuf.initialize(repeating: 0, count: errSize)

        let handle: OpaquePointer? = bridge.withOptionalCString { bridgePtr in
            mask.withCString { maskPtr in
                gateway.withCString { gatewayPtr in
                    dhcpEnd.withCString { dhcpEndPtr in
                        cConfig.bridge_interface = bridgePtr
                        cConfig.mask = maskPtr
                        cConfig.gateway = gatewayPtr
                        cConfig.dhcp_end = dhcpEndPtr
                        cConfig.enable_dhcp = config.dhcpMode.usesVMNetBuiltInDHCP
                        let ctx = Unmanaged.passUnretained(self).toOpaque()
                        return cvmnet_start(&cConfig, { bytes, len, ctx in
                            guard let ctx, let bytes else { return }
                            let daemon = Unmanaged<VMNetDaemon>.fromOpaque(ctx).takeUnretainedValue()
                            let data = Data(bytes: bytes, count: len)
                            daemon.onVMNetPacket(data)
                        }, ctx, errBuf, errSize)
                    }
                }
            }
        }

        guard let handle else {
            let msg = String(cString: errBuf)
            throw DaemonError.vmnetStartFailed(msg)
        }
        self.vmnet = handle

        var status = CVMNetStatus()
        if cvmnet_get_status(handle, &status) {
            vmnetInfo = VMNetInfo(
                mac: tupleCString(status.mac_address),
                maxPacketSize: status.max_packet_size,
                startAddress: tupleCString(status.start_address),
                endAddress: tupleCString(status.end_address),
                subnetMask: tupleCString(status.subnet_mask)
            )
            log("vmnet interface up mac=\(vmnetInfo.mac) max_packet_size=\(vmnetInfo.maxPacketSize) start=\(vmnetInfo.startAddress) end=\(vmnetInfo.endAddress) mask=\(vmnetInfo.subnetMask)")
        }
    }

    fileprivate func onVMNetPacket(_ data: Data) {
        addressObserver.observe(frame: data)
        l2Switch.forwardFromVMNet(frame: data)
    }

    private func setupSockets() throws {
        signal(SIGPIPE, SIG_IGN)
        unlink(config.dataSocketPath)
        unlink(config.controlSocketPath)

        dataListenFD = try makeListenSocket(path: config.dataSocketPath)
        controlListenFD = try makeListenSocket(path: config.controlSocketPath)

        let ds = DispatchSource.makeReadSource(fileDescriptor: dataListenFD, queue: queue)
        ds.setEventHandler { [weak self] in self?.acceptDataClient() }
        ds.setCancelHandler { [weak self] in
            guard let self, self.dataListenFD >= 0 else { return }
            close(self.dataListenFD)
            self.dataListenFD = -1
        }
        ds.resume()
        dataSource = ds

        let cs = DispatchSource.makeReadSource(fileDescriptor: controlListenFD, queue: queue)
        cs.setEventHandler { [weak self] in self?.acceptControlClient() }
        cs.setCancelHandler { [weak self] in
            guard let self, self.controlListenFD >= 0 else { return }
            close(self.controlListenFD)
            self.controlListenFD = -1
        }
        cs.resume()
        controlSource = cs

        setupSignals()
        startTimers()
    }

    private func setupSignals() {
        for (number, name) in [(SIGINT, "SIGINT"), (SIGTERM, "SIGTERM"), (SIGHUP, "SIGHUP"), (SIGQUIT, "SIGQUIT")] {
            // Keep SIGHUP ignored if the daemon was started that way (nohup).
            let previous = signal(number, SIG_IGN)
            if number == SIGHUP && unsafeBitCast(previous, to: Int.self) == unsafeBitCast(SIG_IGN, to: Int.self) {
                continue
            }
            let source = DispatchSource.makeSignalSource(signal: number, queue: queue)
            source.setEventHandler { [weak self] in
                log("\(name) received")
                self?.shutdown()
                exit(0)
            }
            source.resume()
            _signalSources.append(source)
        }
    }

    private func startTimers() {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 60, repeating: 60)
        timer.setEventHandler { [weak self] in
            self?.sampleThroughput()
        }
        timer.resume()
        throughputTimer = timer
        // Initial baseline sample so the first completed minute has a delta.
        sampleThroughput()

        let housekeeping = DispatchSource.makeTimerSource(queue: queue)
        housekeeping.schedule(deadline: .now() + 5, repeating: 5)
        housekeeping.setEventHandler { [weak self] in
            self?.reapClients()
        }
        housekeeping.resume()
        housekeepingTimer = housekeeping
    }

    private func sampleThroughput() {
        let now = Date()
        for client in l2Switch.allClients() {
            client.sampleThroughput(now: now)
        }
    }

    private func reapClients() {
        // Closing the peer of a datagram socket raises no read event, so poll for it.
        for client in l2Switch.allClients() where client.role == .vz && !UnixSocket.hasPeer(client.fd) {
            client.close()
        }
        let now = Date()
        for connection in controlConnections.values where now.timeIntervalSince(connection.lastActivity) > Self.controlIdleTimeout {
            connection.close()
        }
    }

    func shutdown() {
        log("shutting down")
        throughputTimer?.cancel(); throughputTimer = nil
        housekeepingTimer?.cancel(); housekeepingTimer = nil
        if let vmnet { self.vmnet = nil; cvmnet_stop(vmnet) }
        dataSource?.cancel(); dataSource = nil
        controlSource?.cancel(); controlSource = nil
        for client in l2Switch.allClients() { client.close() }
        for connection in controlConnections.values { connection.close() }
        unlink(config.dataSocketPath)
        unlink(config.controlSocketPath)
    }

    private func makeListenSocket(path: String) throws -> Int32 {
        guard let addr = UnixSocket.address(path: path) else {
            throw DaemonError.message("socket path too long: \(path)")
        }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw DaemonError.posix("socket", errno) }

        // Create the socket inaccessible to others until group and mode are set.
        let oldMask = umask(0o177)
        let bindResult = UnixSocket.withSockAddr(addr) { Darwin.bind(fd, $0, $1) }
        let bindError = errno
        umask(oldMask)
        guard bindResult == 0 else {
            close(fd); throw DaemonError.posix("bind(\(path))", bindError)
        }
        do {
            try applySocketPermissions(path: path)
        } catch {
            close(fd); throw error
        }
        guard listen(fd, 128) == 0 else {
            let e = errno; close(fd); throw DaemonError.posix("listen(\(path))", e)
        }
        guard UnixSocket.setNonBlocking(fd) else {
            let e = errno; close(fd); throw DaemonError.posix("fcntl(O_NONBLOCK)", e)
        }
        return fd
    }

    /// Never follows symlinks.
    private func applySocketPermissions(path: String) throws {
        if let group = config.socketGroup, let gid = getGroupID(named: group) {
            if lchown(path, geteuid(), gid) != 0 {
                log("warning: chown \(path) group \(group): \(String(cString: strerror(errno)))")
            }
        } else if let group = config.socketGroup {
            log("warning: group '\(group)' not found, leaving default group")
        }
        guard fchmodat(AT_FDCWD, path, 0o660, AT_SYMLINK_NOFOLLOW) == 0 else {
            throw DaemonError.posix("chmod(\(path))", errno)
        }
    }

    private func accept(_ listenFD: Int32, label: String) -> Int32? {
        let fd = Darwin.accept(listenFD, nil, nil)
        if fd < 0 {
            if errno != EAGAIN && errno != EINTR {
                logLimited("accept", "accept(\(label)): \(String(cString: strerror(errno)))")
            }
            return nil
        }
        return fd
    }

    private func acceptDataClient() {
        guard let cfd = accept(dataListenFD, label: "data") else { return }
        guard l2Switch.clientCount() < Self.maxClients else {
            logLimited("client-limit", "rejecting qemu client: limit of \(Self.maxClients) clients reached")
            close(cfd)
            return
        }
        UnixSocket.setNonBlocking(cfd)
        let client = Client(role: .qemu, name: "qemu-\(cfd)", fd: cfd)
        log("qemu client connected fd=\(cfd) id=\(client.id)")
        add(client) { [weak self] in self?.readFromQEMUClient($0) }
    }

    private func add(_ client: Client, onReadable: @escaping @Sendable (Client) -> Void) {
        client.sampleThroughput()
        client.startIO(queue: queue, onReadable: onReadable) { [weak self] client in
            self?.l2Switch.removeClient(id: client.id)
            let reason = client.failureCode.map { " (write: \(String(cString: strerror($0))))" } ?? ""
            log("\(client.role.rawValue) client disconnected id=\(client.id) name=\(client.name)\(reason)")
        }
        // Only now can the vmnet thread reach it: a write error before startIO would leak the fd.
        l2Switch.addClient(client)
    }

    private func readFromQEMUClient(_ client: Client) {
        let capacity = readScratch.count
        // Bounded so that one busy client cannot starve the others; the source fires again.
        for _ in 0..<Self.readsPerEvent {
            let n = read(client.fd, &readScratch, capacity)
            if n > 0 {
                client.frameParser.append(readScratch[0..<n])
                do {
                    while let frame = try client.frameParser.nextFrame() {
                        handleFrame(frame, from: client)
                    }
                } catch {
                    logLimited("framing", "closing qemu client \(client.id): \(error)")
                    client.close()
                    return
                }
            } else if n == 0 {
                client.close()
                return
            } else if errno == EINTR {
                continue
            } else {
                if errno != EAGAIN && errno != EWOULDBLOCK { client.close() }
                return
            }
        }
    }

    private func readFromVZClient(_ client: Client) {
        let capacity = readScratch.count
        for _ in 0..<Self.readsPerEvent {
            let n = read(client.fd, &readScratch, capacity)
            if n > QEMUFrameParser.maxFrameLength {
                // The datagram filled the buffer, so it was truncated.
                logLimited("vz-oversize", "dropping oversized datagram from \(client.name)")
            } else if n > 0 {
                handleFrame(Data(readScratch[0..<n]), from: client)
            } else if n == 0 {
                if !UnixSocket.hasPeer(client.fd) { client.close(); return }
            } else if errno == EINTR {
                continue
            } else {
                if errno != EAGAIN && errno != EWOULDBLOCK { client.close() }
                return
            }
        }
    }

    private func handleFrame(_ frame: Data, from client: Client) {
        guard frame.count >= 14 else { return }
        client.recordReceived(bytes: frame.count)
        addressObserver.observe(frame: frame, clientID: client.id, clientName: client.name)
        if l2Switch.forwardFromClient(frame: frame, sourceClientID: client.id) {
            writeToVMNet(frame: frame)
        }
    }

    private func writeToVMNet(frame: Data) {
        guard let vmnet else { return }
        guard frame.count <= vmnetInfo.maxPacketSize else {
            vmnetOversizeDrops += 1
            logLimited("vmnet-oversize", "not writing \(frame.count) byte frame to vmnet (max_packet_size \(vmnetInfo.maxPacketSize); check guest MTU)")
            return
        }
        let errSize = 256
        var errBuf = [CChar](repeating: 0, count: errSize)
        let ok = frame.withUnsafeBytes { raw in
            cvmnet_write(vmnet, raw.baseAddress, raw.count, &errBuf, errSize)
        }
        if !ok {
            vmnetWriteErrors += 1
            let msg = String(decoding: errBuf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
            logLimited("vmnet-write", "vmnet write error: \(msg)")
        }
    }

    private func acceptControlClient() {
        guard let cfd = accept(controlListenFD, label: "control") else { return }
        let connection = ControlConnection(
            fd: cfd,
            queue: queue,
            onLine: { [weak self] connection, line in self?.handleControlLine(line, connection) },
            onClose: { [weak self] connection in
                self?.controlConnections.removeValue(forKey: ObjectIdentifier(connection))
            }
        )
        // Root is never locked out, so that it can always shut the daemon down.
        if connection.peerUID != 0 {
            let sameUser = controlConnections.values.filter { $0.peerUID == connection.peerUID }.count
            if controlConnections.count >= Self.maxControlConnections || sameUser >= Self.maxControlConnectionsPerUser {
                logLimited("control-limit", "rejecting control client: too many connections")
                close(cfd)
                return
            }
        }
        controlConnections[ObjectIdentifier(connection)] = connection
        connection.start()
    }

    private func handleControlLine(_ lineData: Data, _ connection: ControlConnection) {
        guard let obj = try? JSONSerialization.jsonObject(with: lineData) as? [String: Any] else {
            connection.send(["ok": false, "error": "invalid json", "code": "invalid_json"])
            return
        }
        let cmd = obj["cmd"] as? String ?? ""
        guard ControlPolicy.isAllowed(command: cmd, peerUID: connection.peerUID) else {
            logLimited("denied", "denied \(cmd) for uid \(connection.peerUID.map(String.init) ?? "?")")
            connection.send(["ok": false, "error": "\(cmd) requires root (use sudo)", "code": "permission_denied"])
            return
        }
        switch cmd {
        case "status", "stats":
            handleStatus(connection)
        case "version":
            connection.send([
                "ok": true,
                "version": VMNetVersion.daemon,
                "protocol_version": VMNetVersion.controlProtocol,
            ])
        case "clients":
            let list = l2Switch.allClients().map { $0.snapshot(macs: l2Switch.macs(clientID: $0.id)) }
            connection.send(["ok": true, "clients": jsonValue(list) ?? []])
        case "neighbors":
            connection.send(["ok": true, "neighbors": jsonValue(l2Switch.neighbors()) ?? []])
        case "leases.list", "leases":
            connection.send(["ok": true, "leases": jsonValue(addressObserver.snapshot()) ?? []])
        case "config.get":
            handleConfigGet(connection)
        case "config.patch", "config.set":
            handleConfigPatch(obj: obj, connection)
        case "attach":
            handleAttach(obj: obj, connection)
        case "ping":
            connection.send(["ok": true, "pong": true])
        case "shutdown":
            connection.send(["ok": true])
            connection.flushBlocking(timeout: 1)
            shutdown()
            exit(0)
        default:
            connection.send(["ok": false, "error": "unknown command: \(cmd)", "code": "unknown_command"])
        }
    }

    private func configJSONObject(_ config: NetworkConfig) -> [String: Any] {
        jsonValue(config) as? [String: Any] ?? [:]
    }

    private func loadDiskConfig() -> NetworkConfig? {
        guard let configPath else { return nil }
        return try? NetworkConfig.load(from: URL(fileURLWithPath: configPath))
    }

    private func handleConfigGet(_ connection: ControlConnection) {
        let diskConfig = loadDiskConfig()
        let effective = diskConfig ?? config
        var resp: [String: Any] = [
            "ok": true,
            "config": configJSONObject(effective),
            "active_config": configJSONObject(config),
        ]
        if let configPath { resp["config_path"] = configPath }
        if let diskConfig {
            resp["restart_required"] = (diskConfig != config)
        } else {
            resp["restart_required"] = false
        }
        connection.send(resp)
    }

    private func handleConfigPatch(obj: [String: Any], _ connection: ControlConnection) {
        guard let configPath else {
            connection.send([
                "ok": false,
                "error": "daemon was started without --config; restart with --config <path> to enable config persistence",
                "code": "config_path_missing"
            ])
            return
        }
        let patchObj = (obj["config"] as? [String: Any]) ?? (obj["patch"] as? [String: Any])
        guard let patchObj else {
            connection.send(["ok": false, "error": "missing config/patch object", "code": "invalid_request"])
            return
        }

        do {
            let baseConfig = loadDiskConfig() ?? config
            let currentData = try JSONEncoder().encode(baseConfig)
            guard var merged = try JSONSerialization.jsonObject(with: currentData) as? [String: Any] else {
                connection.send(["ok": false, "error": "failed to encode current config", "code": "internal_error"])
                return
            }
            for (k, v) in patchObj { merged[k] = v }
            let mergedData = try JSONSerialization.data(withJSONObject: merged)
            let newConfig = try JSONDecoder().decode(NetworkConfig.self, from: mergedData)
            if newConfig.name != config.name {
                connection.send(["ok": false, "error": "changing network name via config.patch is not supported; create a new config instead", "code": "invalid_config"])
                return
            }
            // Refuse to save a config the daemon would not start with.
            let warnings = try newConfig.validate()
            try newConfig.save(to: URL(fileURLWithPath: configPath))
            var resp: [String: Any] = [
                "ok": true,
                "config": configJSONObject(newConfig),
                "active_config": configJSONObject(config),
                "config_path": configPath,
                "restart_required": (newConfig != config)
            ]
            if !warnings.isEmpty { resp["warnings"] = warnings }
            connection.send(resp)
        } catch {
            connection.send(["ok": false, "error": "config.patch failed: \(error)", "code": "invalid_config"])
        }
    }

    private var mtu: UInt64 { vmnetInfo.maxPacketSize - 14 }

    private func handleStatus(_ connection: ControlConnection) {
        let diskConfig = loadDiskConfig()
        let restartRequired = diskConfig.map { $0 != config } ?? false
        var resp: [String: Any] = [
            "ok": true,
            "version": VMNetVersion.daemon,
            "protocol_version": VMNetVersion.controlProtocol,
            "name": config.name,
            "mode": config.mode.rawValue,
            "subnet": config.subnet,
            "mask": config.mask,
            "gateway": config.gateway,
            "dhcp_end": config.dhcpEnd,
            "dhcp": config.dhcpMode == .vmnet ? "on" : "off", // legacy
            "dhcp_mode": config.dhcpMode.rawValue, // active runtime mode
            "active_dhcp_mode": config.dhcpMode.rawValue,
            // vmnet serves DHCPv4 itself unless turned off or in bridged mode.
            "dhcp_v4_active": vmnet != nil && config.mode != .bridged && config.dhcpMode == .vmnet,
            "dhcp_v6_active": false,
            "ra_active": false,
            "data_socket": config.dataSocketPath,
            "control_socket": config.controlSocketPath,
            "state_dir": config.stateDir,
            "vmnet_mac": vmnetInfo.mac,
            "vmnet_start_address": vmnetInfo.startAddress,
            "vmnet_end_address": vmnetInfo.endAddress,
            "vmnet_subnet_mask": vmnetInfo.subnetMask,
            "max_packet_size": vmnetInfo.maxPacketSize,
            "mtu": mtu,
            "vmnet_write_errors": vmnetWriteErrors,
            "vmnet_oversize_drops": vmnetOversizeDrops,
            "client_count": l2Switch.clientCount(),
            "uptime_seconds": Int(Date().timeIntervalSince(startedAt)),
            "restart_required": restartRequired,
        ]
        if let configPath { resp["config_path"] = configPath }
        if let diskConfig {
            resp["pending_dhcp_mode"] = diskConfig.dhcpMode.rawValue
            resp["pending_config_differs"] = restartRequired
        }
        connection.send(resp)
    }

    private func handleAttach(obj: [String: Any], _ connection: ControlConnection) {
        guard let passedFD = connection.takePendingFD() else {
            connection.send(["ok": false, "error": "attach requires one SCM_RIGHTS datagram fd", "code": "fd_missing"])
            return
        }
        func reject(_ error: String, code: String) {
            close(passedFD)
            connection.send(["ok": false, "error": error, "code": code])
        }
        if let role = obj["role"] as? String, role != ClientRole.vz.rawValue {
            return reject("unsupported role (only vz can attach)", code: "invalid_role")
        }
        guard UnixSocket.isConnectedUnixDatagram(passedFD) else {
            return reject("fd must be one end of an AF_UNIX SOCK_DGRAM socketpair", code: "invalid_fd")
        }
        guard l2Switch.clientCount() < Self.maxClients else {
            return reject("limit of \(Self.maxClients) clients reached", code: "too_many_clients")
        }
        // Names end up in logs and listings.
        let requested = String(String.UnicodeScalarView(
            (obj["name"] as? String ?? "").unicodeScalars
                .filter { !CharacterSet.controlCharacters.contains($0) && !CharacterSet.newlines.contains($0) }
                .prefix(128)
        ))
        let name = requested.isEmpty ? "vz-\(passedFD)" : requested

        UnixSocket.setNonBlocking(passedFD)
        // increase socket buffers for datagram frames
        var bufSize: Int32 = 4 * 1024 * 1024
        for option in [SO_SNDBUF, SO_RCVBUF] where setsockopt(passedFD, SOL_SOCKET, option, &bufSize, socklen_t(MemoryLayout<Int32>.size)) != 0 {
            logLimited("sockbuf", "warning: setsockopt on attached fd: \(String(cString: strerror(errno)))")
        }

        let client = Client(role: .vz, name: name, fd: passedFD)
        log("vz client attached name=\(name) fd=\(passedFD) id=\(client.id)")
        add(client) { [weak self] in self?.readFromVZClient($0) }

        var resp: [String: Any] = [
            "ok": true,
            "client_id": client.id.uuidString,
            "name": name,
            "mtu": mtu,
            "max_packet_size": vmnetInfo.maxPacketSize,
        ]
        if config.mode != .bridged {
            resp["gateway"] = vmnetInfo.startAddress.isEmpty ? config.gateway : vmnetInfo.startAddress
            resp["mask"] = vmnetInfo.subnetMask.isEmpty ? config.mask : vmnetInfo.subnetMask
        }
        connection.send(resp)
    }
}

do {
    let parsed = try DaemonArguments.parse(Array(CommandLine.arguments.dropFirst()))
    if parsed.showHelp {
        print(DaemonArguments.usage)
        exit(0)
    }
    for warning in parsed.warnings { log("warning: \(warning)") }
    let daemon = VMNetDaemon(config: parsed.config, configPath: parsed.configPath)
    try daemon.run()
} catch {
    log("error: \(error)")
    exit(1)
}
