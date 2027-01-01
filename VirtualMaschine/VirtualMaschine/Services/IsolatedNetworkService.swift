//
//  IsolatedNetworkService.swift
//  VirtualMaschine
//

import Foundation
import Darwin

/// Per-user directory (mode 0700) holding the QEMU stream sockets of isolated networks.
nonisolated func isolatedNetworkSocketDirectory() -> String {
    let appName = Bundle.main.bundleIdentifier?.split(separator: ".").last.map(String.init) ?? "VirtualMaschine"
    let preferred = NSTemporaryDirectory().appending("vmiso-\(appName)")
    // "/" + 12 hex digits + ".sock" must still fit into sockaddr_un.
    if preferred.utf8.count + 18 < MemoryLayout.size(ofValue: sockaddr_un().sun_path) {
        return preferred
    }
    return "/tmp/vmiso-\(getuid())-\(appName)"
}

nonisolated func isolatedNetworkSocketPath(for networkID: UUID) -> String {
    let id = networkID.uuidString.replacingOccurrences(of: "-", with: "").prefix(12)
    return "\(isolatedNetworkSocketDirectory())/\(id).sock"
}

nonisolated enum IsolatedNetworkError: LocalizedError {
    case socketPairFailed(String)
    case bindFailed(String)
    case listenFailed(String)
    case socketInUse(String)
    case unsafeSocketDirectory(String)
    case notRegistered

    var errorDescription: String? {
        switch self {
        case .socketPairFailed(let msg): return "socketpair failed: \(msg)"
        case .bindFailed(let msg): return "bind failed: \(msg)"
        case .listenFailed(let msg): return "listen failed: \(msg)"
        case .socketInUse(let path): return "The isolated network socket \(path) is in use by another process."
        case .unsafeSocketDirectory(let path): return "The socket directory \(path) is not a private directory of the current user."
        case .notRegistered: return "The selected isolated network could not be found."
        }
    }
}

/// In-process isolated virtual L2 network.
///
/// No vmnet, no host interface, no NAT/forwarding. Only VM ports attached to the same
/// network can exchange Ethernet frames.
@MainActor
final class IsolatedNetworkManager {
    static let shared = IsolatedNetworkManager()

    private var networks: [UUID: IsolatedNetworkRuntime] = [:]
    private var configs: [UUID: IsolatedNetworkConfiguration] = [:]

    private init() {}

    static func socketPath(for networkID: UUID) -> String {
        isolatedNetworkSocketPath(for: networkID)
    }

    func register(config: IsolatedNetworkConfiguration) {
        configs[config.id] = config
        networks[config.id]?.updateConfig(config)
    }

    func register(configs: [IsolatedNetworkConfiguration]) {
        for config in configs { register(config: config) }
    }

    /// Forgets a deleted network and tears down its runtime.
    func unregister(networkID: UUID) {
        configs.removeValue(forKey: networkID)
        networks.removeValue(forKey: networkID)?.shutdown()
    }

    /// The runtime of a registered network. Runtimes live until the network is deleted
    /// or the app quits, so that DHCP leases survive VM restarts.
    func runtime(for networkID: UUID) throws -> IsolatedNetworkRuntime {
        guard let config = configs[networkID] else {
            throw IsolatedNetworkError.notRegistered
        }
        if let existing = networks[networkID] {
            existing.updateConfig(config)
            return existing
        }
        let runtime = IsolatedNetworkRuntime(networkID: networkID, config: config)
        networks[networkID] = runtime
        return runtime
    }

    /// Detaches a port handed to a virtual machine that stopped.
    func removePort(_ portID: UUID, networkID: UUID) {
        networks[networkID]?.removePort(portID)
    }

    func shutdownAll() {
        for (_, runtime) in networks { runtime.shutdown() }
        networks.removeAll()
    }

    func status(for networkID: UUID) -> IsolatedNetworkRuntime.Status {
        networks[networkID]?.status() ?? .init(portCount: 0, dhcpV4Leases: [], dhcpV6Leases: [])
    }
}

/// The switch of one isolated network.
///
/// `@unchecked Sendable`: all mutable state, including the ports and DHCP services, is
/// confined to `queue`. Public methods hop onto the queue; private ones run on it.
nonisolated final class IsolatedNetworkRuntime: @unchecked Sendable {
    /// QEMU's largest network packet (`NET_BUFSIZE`).
    static let maximumFrameLength = 69_632
    private static let minimumFrameLength = 14

    let networkID: UUID
    let qemuSocketPath: String

    private let queue = DispatchQueue(label: "ai.mawe.VirtualMaschine.isolated-network")
    private var switchState = L2SwitchState()
    private var ports: [UUID: IsolatedNetworkPort] = [:]
    private var listener: UnixStreamListener?
    private var config: IsolatedNetworkConfiguration?
    private var dhcpV4: IsolatedNetworkDHCPv4Server?
    private var dhcpV6: IsolatedNetworkDHCPv6RAService?
    private var raTimer: DispatchSourceTimer?

    init(networkID: UUID, config: IsolatedNetworkConfiguration) {
        self.networkID = networkID
        self.qemuSocketPath = isolatedNetworkSocketPath(for: networkID)
        queue.sync {
            applyConfig(config)
            do {
                try startListener()
            } catch {
                // Reported again by `ensureQEMUSocket()` when a QEMU guest is started.
                NSLog("IsolatedNetworkRuntime: failed to start listener at %@: %@", qemuSocketPath, error.localizedDescription)
            }
        }
    }

    var isEmpty: Bool { queue.sync { ports.isEmpty } }

    func updateConfig(_ config: IsolatedNetworkConfiguration) {
        queue.sync { applyConfig(config) }
    }

    nonisolated struct Status: Sendable {
        var portCount: Int
        var dhcpV4Leases: [DHCPLease]
        var dhcpV6Leases: [DHCPv6Lease]
        var dhcpV6LeaseCount: Int { dhcpV6Leases.count }
    }

    func status() -> Status {
        queue.sync {
            Status(
                portCount: ports.count,
                dhcpV4Leases: dhcpV4?.activeLeases() ?? [],
                dhcpV6Leases: dhcpV6?.activeLeases() ?? []
            )
        }
    }

    /// Makes sure QEMU can connect, restarting a listener whose socket file disappeared.
    func ensureQEMUSocket() throws {
        try queue.sync {
            if let listener, listener.isListening { return }
            listener?.stop()
            listener = nil
            try startListener()
        }
    }

    /// Attaches a new datagram port and returns the descriptor for Virtualization.framework.
    func makeVZFileHandle() throws -> (handle: FileHandle, portID: UUID) {
        var fds: [Int32] = [0, 0]
        guard socketpair(AF_UNIX, SOCK_DGRAM, 0, &fds) == 0 else {
            throw IsolatedNetworkError.socketPairFailed(SocketUtilities.errnoString())
        }
        let vmFD = fds[0]
        let switchFD = fds[1]
        for fd in fds {
            SocketUtilities.setCloseOnExec(fd)
            SocketUtilities.setNoSigPipe(fd)
            SocketUtilities.tuneDatagramBuffers(fd)
        }
        // Only our end is non-blocking; the other one belongs to Virtualization.framework.
        SocketUtilities.setNonBlocking(switchFD)

        let portID = queue.sync {
            let port = DatagramPort(fd: switchFD, queue: queue) { [weak self] frame, portID in
                self?.handleIncoming(frame: frame, from: portID)
            } onClose: { [weak self] portID in
                self?.removePortOnQueue(portID)
            }
            addPort(port)
            return port.id
        }
        return (FileHandle(fileDescriptor: vmFD, closeOnDealloc: true), portID)
    }

    func removePort(_ portID: UUID) {
        queue.sync { removePortOnQueue(portID) }
    }

    func shutdown() {
        queue.sync {
            listener?.stop()
            listener = nil
            raTimer?.cancel()
            raTimer = nil
            let values = Array(ports.values)
            ports.removeAll()
            switchState.removeAll()
            for p in values { p.close() }
        }
    }

    // MARK: - Queue confined

    private func applyConfig(_ newConfig: IsolatedNetworkConfiguration) {
        dispatchPrecondition(condition: .onQueue(queue))
        let oldConfig = config
        guard newConfig != oldConfig else { return }
        config = newConfig

        // Services are only replaced when their settings change, and keep their leases.
        if oldConfig.map({ !newConfig.hasSameDHCPv4Settings(as: $0) }) ?? true {
            let server = IsolatedNetworkDHCPv4Server(config: newConfig)
            if let previous = dhcpV4 { server?.adoptBindings(from: previous) }
            dhcpV4 = server
        }
        if oldConfig.map({ !newConfig.hasSameDHCPv6Settings(as: $0) }) ?? true {
            let service = IsolatedNetworkDHCPv6RAService(config: newConfig)
            if let previous = dhcpV6 { service?.adoptLeases(from: previous) }
            dhcpV6 = service
            restartRATimer()
        }
    }

    private func startListener() throws {
        dispatchPrecondition(condition: .onQueue(queue))
        let listener = UnixStreamListener(path: qemuSocketPath, queue: queue) { [weak self] fd in
            self?.acceptQEMUConnection(fd: fd)
        }
        try listener.start()
        self.listener = listener
    }

    private func acceptQEMUConnection(fd: Int32) {
        SocketUtilities.setCloseOnExec(fd)
        SocketUtilities.setNoSigPipe(fd)
        SocketUtilities.setOption(fd, SO_SNDBUF, 1024 * 1024)
        SocketUtilities.setOption(fd, SO_RCVBUF, 1024 * 1024)
        SocketUtilities.setNonBlocking(fd)
        let port = StreamFramedPort(fd: fd, queue: queue) { [weak self] frame, portID in
            self?.handleIncoming(frame: frame, from: portID)
        } onClose: { [weak self] portID in
            self?.removePortOnQueue(portID)
        }
        addPort(port)
    }

    private func addPort(_ port: IsolatedNetworkPort) {
        ports[port.id] = port
        port.start()
    }

    private func removePortOnQueue(_ portID: UUID) {
        dispatchPrecondition(condition: .onQueue(queue))
        guard let port = ports.removeValue(forKey: portID) else { return }
        switchState.remove(portID: portID)
        port.close()
    }

    private func handleIncoming(frame: Data, from sourceID: UUID) {
        dispatchPrecondition(condition: .onQueue(queue))
        guard frame.count >= Self.minimumFrameLength, frame.count <= Self.maximumFrameLength else { return }

        // DHCPv4 server (isolated, optional)
        if let dhcpV4 {
            for reply in dhcpV4.handle(frame: frame) {
                forward(frame: reply, from: nil)
            }
        }

        // DHCPv6 / RA (isolated, optional)
        if let dhcpV6 {
            for reply in dhcpV6.handle(frame: frame) {
                forward(frame: reply, from: nil)
            }
        }

        forward(frame: frame, from: sourceID)
    }

    private func restartRATimer() {
        raTimer?.cancel()
        raTimer = nil
        guard let dhcpV6, config?.raEnabled == true else {
            return
        }
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 2, repeating: .seconds(30))
        nonisolated(unsafe) let service = dhcpV6
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            guard let ra = service.periodicRA() else { return }
            self.forward(frame: ra, from: nil)
        }
        self.raTimer = timer
        timer.resume()
    }

    /// `sourceID` is `nil` for frames generated by the network itself (e.g. DHCP replies).
    private func forward(frame: Data, from sourceID: UUID?) {
        let destinations = switchState.destinations(for: frame, sourceID: sourceID, portIDs: ports.keys)
            .compactMap { ports[$0] }
        for port in destinations {
            port.send(frame: frame)
        }
    }
}

nonisolated private protocol IsolatedNetworkPort: AnyObject, Sendable {
    var id: UUID { get }
    func start()
    func send(frame: Data)
    func close()
}

/// Closes a descriptor once every dispatch source cancel handler referring to it is gone.
nonisolated private final class DescriptorOwner: Sendable {
    let fd: Int32
    init(_ fd: Int32) { self.fd = fd }
    deinit { Darwin.close(fd) }
}

/// A Virtualization.framework guest: one Ethernet frame per datagram. Queue confined.
nonisolated private final class DatagramPort: IsolatedNetworkPort, @unchecked Sendable {
    let id = UUID()
    private let descriptor: DescriptorOwner
    private let queue: DispatchQueue
    private let onFrame: (Data, UUID) -> Void
    private let onClose: (UUID) -> Void
    private var source: DispatchSourceRead?
    private var closed = false
    private var buffer = [UInt8](repeating: 0, count: IsolatedNetworkRuntime.maximumFrameLength + 1)

    init(fd: Int32, queue: DispatchQueue, onFrame: @escaping (Data, UUID) -> Void, onClose: @escaping (UUID) -> Void) {
        self.descriptor = DescriptorOwner(fd)
        self.queue = queue
        self.onFrame = onFrame
        self.onClose = onClose
    }

    func start() {
        let source = DispatchSource.makeReadSource(fileDescriptor: descriptor.fd, queue: queue)
        source.setEventHandler { [weak self, weak source] in
            guard let self else { source?.cancel(); return }
            self.readAvailable()
        }
        source.setCancelHandler { [descriptor] in
            _ = descriptor
        }
        self.source = source
        source.resume()
    }

    private func readAvailable() {
        // Bounded per event so one flooding guest cannot starve the other ports.
        var budget = 256
        while !closed && budget > 0 {
            budget -= 1
            let n = buffer.withUnsafeMutableBytes { raw in
                Darwin.read(descriptor.fd, raw.baseAddress!, raw.count)
            }
            if n > 0 {
                onFrame(Data(buffer[0..<n]), id)
            } else if n == 0 {
                continue // An empty datagram, not end of file.
            } else if errno == EINTR {
                continue
            } else if errno == EAGAIN || errno == EWOULDBLOCK {
                return
            } else {
                finish()
            }
        }
    }

    func send(frame: Data) {
        guard !closed else { return }
        var result = 0
        repeat {
            result = frame.withUnsafeBytes { raw in
                Darwin.write(descriptor.fd, raw.baseAddress, raw.count)
            }
        } while result < 0 && errno == EINTR
        // Datagram sockets have no end of file; a closed peer only shows up when sending.
        if result < 0 && [ECONNRESET, ENOTCONN, EDESTADDRREQ, EPIPE, ECONNREFUSED].contains(errno) {
            finish()
        }
    }

    func close() { finish() }

    private func finish() {
        guard !closed else { return }
        closed = true
        source?.cancel()
        source = nil
        onClose(id)
    }
}

/// A QEMU `-netdev stream` guest: frames prefixed with their 32-bit big-endian length. Queue confined.
nonisolated private final class StreamFramedPort: IsolatedNetworkPort, @unchecked Sendable {
    private static let maximumPendingBytes = 4 * 1024 * 1024

    let id = UUID()
    private let descriptor: DescriptorOwner
    private let queue: DispatchQueue
    private let onFrame: (Data, UUID) -> Void
    private let onClose: (UUID) -> Void
    private var source: DispatchSourceRead?
    private var writeSource: DispatchSourceWrite?
    private var closed = false
    private var readBuffer = [UInt8](repeating: 0, count: 65536)
    private var inbound: [UInt8] = []
    private var outbound: [UInt8] = []
    private var outboundOffset = 0

    init(fd: Int32, queue: DispatchQueue, onFrame: @escaping (Data, UUID) -> Void, onClose: @escaping (UUID) -> Void) {
        self.descriptor = DescriptorOwner(fd)
        self.queue = queue
        self.onFrame = onFrame
        self.onClose = onClose
    }

    func start() {
        let source = DispatchSource.makeReadSource(fileDescriptor: descriptor.fd, queue: queue)
        source.setEventHandler { [weak self, weak source] in
            guard let self else { source?.cancel(); return }
            self.readAvailable()
        }
        source.setCancelHandler { [descriptor] in
            _ = descriptor
        }
        self.source = source
        source.resume()
    }

    private func readAvailable() {
        // Bounded per event; the source fires again while data remains.
        var budget = 4
        while !closed && budget > 0 {
            budget -= 1
            let n = readBuffer.withUnsafeMutableBytes { raw in
                Darwin.read(descriptor.fd, raw.baseAddress!, raw.count)
            }
            if n > 0 {
                inbound.append(contentsOf: readBuffer[0..<n])
                drainFrames()
            } else if n == 0 {
                finish()
            } else if errno == EINTR {
                continue
            } else if errno == EAGAIN || errno == EWOULDBLOCK {
                return
            } else {
                finish()
            }
        }
    }

    private func drainFrames() {
        var offset = 0
        while !closed && inbound.count - offset >= 4 {
            let length = Int(inbound[offset..<(offset + 4)].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) })
            guard length <= IsolatedNetworkRuntime.maximumFrameLength else {
                finish() // The stream is corrupt; there is no way to resynchronise.
                return
            }
            guard inbound.count - offset - 4 >= length else { break }
            let frame = Data(inbound[(offset + 4)..<(offset + 4 + length)])
            offset += 4 + length
            if length > 0 { onFrame(frame, id) }
        }
        inbound.removeFirst(offset)
    }

    /// Frames are only dropped as a whole, before any of their bytes reached the socket.
    func send(frame: Data) {
        guard !closed, outbound.count - outboundOffset + 4 + frame.count <= Self.maximumPendingBytes else { return }
        var length = UInt32(frame.count).bigEndian
        withUnsafeBytes(of: &length) { outbound.append(contentsOf: $0) }
        outbound.append(contentsOf: frame)
        if writeSource == nil { flush() }
    }

    private func flush() {
        while !closed && outboundOffset < outbound.count {
            let n = outbound.withUnsafeBytes { raw in
                Darwin.write(descriptor.fd, raw.baseAddress! + outboundOffset, raw.count - outboundOffset)
            }
            if n > 0 {
                outboundOffset += n
            } else if n < 0 && errno == EINTR {
                continue
            } else if n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS) {
                if outboundOffset > 1024 * 1024 {
                    outbound.removeFirst(outboundOffset)
                    outboundOffset = 0
                }
                waitUntilWritable()
                return
            } else {
                finish()
                return
            }
        }
        outbound.removeAll(keepingCapacity: true)
        outboundOffset = 0
        writeSource?.cancel()
        writeSource = nil
    }

    private func waitUntilWritable() {
        guard writeSource == nil else { return }
        let writeSource = DispatchSource.makeWriteSource(fileDescriptor: descriptor.fd, queue: queue)
        writeSource.setEventHandler { [weak self, weak writeSource] in
            guard let self else { writeSource?.cancel(); return }
            self.flush()
        }
        writeSource.setCancelHandler { [descriptor] in
            _ = descriptor
        }
        self.writeSource = writeSource
        writeSource.resume()
    }

    func close() { finish() }

    private func finish() {
        guard !closed else { return }
        closed = true
        source?.cancel()
        source = nil
        writeSource?.cancel()
        writeSource = nil
        onClose(id)
    }
}

/// Listening socket of one network. Queue confined.
nonisolated private final class UnixStreamListener: @unchecked Sendable {
    private let path: String
    private let queue: DispatchQueue
    private let onAccept: (Int32) -> Void
    private var source: DispatchSourceRead?
    private var boundInode: ino_t?

    init(path: String, queue: DispatchQueue, onAccept: @escaping (Int32) -> Void) {
        self.path = path
        self.queue = queue
        self.onAccept = onAccept
    }

    /// Whether the socket file we bound is still the one at `path`.
    var isListening: Bool {
        guard source != nil, let boundInode else { return false }
        return inode() == boundInode
    }

    func start() throws {
        try preparePrivateDirectory((path as NSString).deletingLastPathComponent)

        var info = stat()
        if lstat(path, &info) == 0 {
            // Only a stale socket may be removed, never one another instance listens on.
            guard info.st_mode & S_IFMT == S_IFSOCK, !isAlive() else {
                throw IsolatedNetworkError.socketInUse(path)
            }
            _ = unlink(path)
        }

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw IsolatedNetworkError.bindFailed(SocketUtilities.errnoString()) }
        SocketUtilities.setCloseOnExec(fd)

        guard let bindResult = SocketUtilities.withUnixAddress(path, { Darwin.bind(fd, $0, $1) }) else {
            Darwin.close(fd)
            throw IsolatedNetworkError.bindFailed("path too long")
        }
        guard bindResult == 0 else {
            let msg = SocketUtilities.errnoString(); Darwin.close(fd)
            throw IsolatedNetworkError.bindFailed(msg)
        }
        guard Darwin.listen(fd, 16) == 0 else {
            let msg = SocketUtilities.errnoString(); Darwin.close(fd)
            throw IsolatedNetworkError.listenFailed(msg)
        }
        boundInode = inode()
        SocketUtilities.setNonBlocking(fd)

        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [weak self, weak source] in
            guard let self else { source?.cancel(); return }
            self.acceptLoop(fd: fd)
        }
        source.setCancelHandler {
            Darwin.close(fd)
        }
        self.source = source
        source.resume()
    }

    private func acceptLoop(fd: Int32) {
        while true {
            let cfd = Darwin.accept(fd, nil, nil)
            if cfd >= 0 {
                onAccept(cfd)
            } else if errno == EINTR {
                continue
            } else {
                return
            }
        }
    }

    func stop() {
        source?.cancel()
        source = nil
        if let boundInode, inode() == boundInode {
            _ = unlink(path)
        }
        boundInode = nil
    }

    private func inode() -> ino_t? {
        var info = stat()
        return lstat(path, &info) == 0 ? info.st_ino : nil
    }

    private func isAlive() -> Bool {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }
        return SocketUtilities.connect(fd, toUnixPath: path)
    }

    private func preparePrivateDirectory(_ directory: String) throws {
        if mkdir(directory, 0o700) != 0 && errno != EEXIST {
            throw IsolatedNetworkError.bindFailed(SocketUtilities.errnoString())
        }
        var info = stat()
        guard lstat(directory, &info) == 0,
              info.st_mode & S_IFMT == S_IFDIR,
              info.st_uid == getuid(),
              info.st_mode & 0o077 == 0 || chmod(directory, 0o700) == 0 else {
            throw IsolatedNetworkError.unsafeSocketDirectory(directory)
        }
    }
}

/// MAC learning table of the switch.
nonisolated struct L2SwitchState: Sendable {
    static let agingTime: Duration = .seconds(300)
    /// Bounds the table a guest can fill with random source addresses.
    static let maximumAddressesPerPort = 1024

    private struct Entry: Sendable {
        var portID: UUID
        var lastSeen: ContinuousClock.Instant
    }

    private var macTable: [UInt64: Entry] = [:]
    private var addressCounts: [UUID: Int] = [:]

    var addressCount: Int { macTable.count }

    mutating func remove(portID: UUID) {
        macTable = macTable.filter { $0.value.portID != portID }
        addressCounts[portID] = nil
    }

    mutating func removeAll() {
        macTable.removeAll()
        addressCounts.removeAll()
    }

    /// Learns the source address of a frame received on `sourceID` and returns the ports
    /// it has to be sent to. Synthetic frames (`sourceID == nil`) are not learned.
    mutating func destinations(
        for frame: Data,
        sourceID: UUID?,
        portIDs: some Collection<UUID>,
        now: ContinuousClock.Instant = .now
    ) -> [UUID] {
        if frame.count >= 12 {
            if let sourceID, let src = macKey(frame: frame, offset: 6), !isMulticast(mac: src) {
                learn(src, portID: sourceID, now: now)
            }
            if let dst = macKey(frame: frame, offset: 0), !isMulticast(mac: dst), let entry = macTable[dst],
               now - entry.lastSeen < Self.agingTime, entry.portID != sourceID, portIDs.contains(entry.portID) {
                return [entry.portID]
            }
        }
        return portIDs.filter { $0 != sourceID }
    }

    private mutating func learn(_ mac: UInt64, portID: UUID, now: ContinuousClock.Instant) {
        if let entry = macTable[mac], entry.portID == portID {
            macTable[mac]?.lastSeen = now
            return
        }
        if addressCounts[portID, default: 0] >= Self.maximumAddressesPerPort {
            let expired = macTable.filter { now - $0.value.lastSeen >= Self.agingTime }
            for (key, entry) in expired {
                macTable[key] = nil
                addressCounts[entry.portID, default: 1] -= 1
            }
            guard addressCounts[portID, default: 0] < Self.maximumAddressesPerPort else { return }
        }
        if let previous = macTable[mac] {
            addressCounts[previous.portID, default: 1] -= 1
        }
        macTable[mac] = Entry(portID: portID, lastSeen: now)
        addressCounts[portID, default: 0] += 1
    }

    private func macKey(frame: Data, offset: Int) -> UInt64? {
        guard frame.count >= offset + 6 else { return nil }
        var value: UInt64 = 0
        for i in 0..<6 {
            value = (value << 8) | UInt64(frame[frame.startIndex + offset + i])
        }
        return value
    }

    private func isMulticast(mac: UInt64) -> Bool {
        ((mac >> 40) & 0x01) == 0x01
    }
}
