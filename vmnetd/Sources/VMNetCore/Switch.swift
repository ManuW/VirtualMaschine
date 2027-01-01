import Foundation
import Darwin

public struct NeighborEntry: Codable, Sendable {
    public var mac: String
    public var clientID: String?
    public var clientName: String?
    public var source: String // "learned" / "vmnet"
    public var lastSeen: String
}

public final class L2Switch: @unchecked Sendable {
    private enum Port: Hashable {
        case client(UUID)
        case vmnet // host, gateway and (bridged) LAN
    }

    private struct Entry {
        var port: Port
        var lastSeen: Date
    }

    private let lock = NSLock()
    private var clients: [UUID: Client] = [:]
    private var macTable: [UInt64: Entry] = [:]
    private var portMACs: [Port: Set<UInt64>] = [:]
    private let agingSeconds: TimeInterval
    private let maxMACsPerClient: Int
    private let maxVMNetMACs: Int
    private let protectVMNetMACs: Bool
    private let now: @Sendable () -> Date

    /// Called (outside the lock) for MAC moves and rejected MAC claims. Set before use.
    public var onWarning: (@Sendable (String) -> Void)?

    /// With `protectVMNetMACs`, clients cannot take over an address seen on the vmnet side.
    public init(
        protectVMNetMACs: Bool = true,
        agingSeconds: TimeInterval = 300,
        maxMACsPerClient: Int = 256,
        maxVMNetMACs: Int = 2048,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.protectVMNetMACs = protectVMNetMACs
        self.agingSeconds = agingSeconds
        self.maxMACsPerClient = maxMACsPerClient
        self.maxVMNetMACs = maxVMNetMACs
        self.now = now
    }

    public func addClient(_ client: Client) {
        lock.lock()
        clients[client.id] = client
        lock.unlock()
    }

    @discardableResult
    public func removeClient(id: UUID) -> Client? {
        lock.lock()
        let c = clients.removeValue(forKey: id)
        // remove mac entries pointing to it
        for key in portMACs.removeValue(forKey: .client(id)) ?? [] {
            macTable.removeValue(forKey: key)
        }
        lock.unlock()
        return c
    }

    public func client(id: UUID) -> Client? {
        lock.lock(); defer { lock.unlock() }; return clients[id]
    }

    public func allClients() -> [Client] {
        lock.lock(); defer { lock.unlock() }; return Array(clients.values)
    }

    public func clientCount() -> Int {
        lock.lock(); defer { lock.unlock() }; return clients.count
    }

    /// MACs currently learned on a client port.
    public func macs(clientID: UUID) -> [String] {
        lock.lock(); defer { lock.unlock() }
        return (portMACs[.client(clientID)] ?? [])
            .filter { freshPortLocked($0) != nil }
            .sorted()
            .map(Self.string(fromKey:))
    }

    public func neighbors() -> [NeighborEntry] {
        lock.lock()
        let current = now()
        let fmt = ISO8601DateFormatter()
        var result: [NeighborEntry] = []
        for (key, entry) in macTable {
            if current.timeIntervalSince(entry.lastSeen) > agingSeconds { continue }
            var clientID: UUID?
            if case .client(let id) = entry.port { clientID = id }
            result.append(NeighborEntry(
                mac: Self.string(fromKey: key),
                clientID: clientID?.uuidString,
                clientName: clientID.flatMap { clients[$0]?.name },
                source: clientID == nil ? "vmnet" : "learned",
                lastSeen: fmt.string(from: entry.lastSeen)
            ))
        }
        lock.unlock()
        return result.sorted { $0.mac < $1.mac }
    }

    /// Forward a frame coming from a local client to other clients.
    /// Returns true if the caller must also write it to vmnet.
    public func forwardFromClient(frame: Data, sourceClientID: UUID) -> Bool {
        guard frame.count >= 14 else { return false }
        let dst = Self.key(frame, offset: 0)
        let src = Self.key(frame, offset: 6)

        var targets: [Client] = []
        var toVMNet = true
        lock.lock()
        let warning = learnLocked(src, port: .client(sourceClientID))
        let destination = Self.isMulticast(dst) ? nil : freshPortLocked(dst)
        switch destination {
        case .client(let id):
            toVMNet = false
            if id != sourceClientID, let target = clients[id] { targets = [target] }
        case .vmnet:
            break
        case nil:
            // broadcast, multicast or unknown unicast
            targets = clients.values.filter { $0.id != sourceClientID }
        }
        lock.unlock()

        if let warning { onWarning?(warning) }
        deliver(frame, to: targets)
        return toVMNet
    }

    /// Forward a frame coming from vmnet to local clients.
    public func forwardFromVMNet(frame: Data) {
        guard frame.count >= 14 else { return }
        let dst = Self.key(frame, offset: 0)
        let src = Self.key(frame, offset: 6)

        var targets: [Client] = []
        lock.lock()
        let warning = learnLocked(src, port: .vmnet)
        let destination = Self.isMulticast(dst) ? nil : freshPortLocked(dst)
        switch destination {
        case .client(let id):
            if let target = clients[id] { targets = [target] }
        case .vmnet:
            break
        case nil:
            targets = Array(clients.values)
        }
        lock.unlock()

        if let warning { onWarning?(warning) }
        deliver(frame, to: targets)
    }

    private func freshPortLocked(_ key: UInt64) -> Port? {
        guard let entry = macTable[key], now().timeIntervalSince(entry.lastSeen) <= agingSeconds else { return nil }
        return entry.port
    }

    private func learnLocked(_ key: UInt64, port: Port) -> String? {
        // don't learn multicast/broadcast as source
        if Self.isMulticast(key) { return nil }
        if case .client(let id) = port, clients[id] == nil { return nil }
        var warning: String?
        if let old = macTable[key] {
            if old.port == port {
                macTable[key]?.lastSeen = now()
                return nil
            }
            if freshPortLocked(key) != nil {
                switch (old.port, port) {
                case (.client, .vmnet):
                    return nil // possibly our own frame reflected by vmnet
                case (.vmnet, .client(let id)):
                    // A guest must not take over the host's or gateway's address.
                    if protectVMNetMACs {
                        return "client \(describeLocked(id)) uses vmnet-side MAC \(Self.string(fromKey: key)); not learned"
                    }
                    warning = "MAC \(Self.string(fromKey: key)) moved from vmnet to \(describeLocked(id))"
                case (.client(let from), .client(let to)):
                    warning = "MAC \(Self.string(fromKey: key)) moved from \(describeLocked(from)) to \(describeLocked(to)) (duplicate MAC?)"
                case (.vmnet, .vmnet):
                    break
                }
            }
            portMACs[old.port]?.remove(key)
            macTable.removeValue(forKey: key)
        }

        let limit = port == .vmnet ? maxVMNetMACs : maxMACsPerClient
        if let known = portMACs[port], known.count >= limit,
           let oldest = known.min(by: { macTable[$0]!.lastSeen < macTable[$1]!.lastSeen }) {
            portMACs[port]?.remove(oldest)
            macTable.removeValue(forKey: oldest)
        }
        macTable[key] = Entry(port: port, lastSeen: now())
        portMACs[port, default: []].insert(key)
        return warning
    }

    private func describeLocked(_ id: UUID) -> String {
        "\(clients[id]?.name ?? "?") (\(id))"
    }

    private func deliver(_ frame: Data, to targets: [Client]) {
        var framed: Data? // built once, shared by all QEMU targets
        for client in targets {
            switch client.role {
            case .qemu:
                if framed == nil {
                    var header = UInt32(frame.count).bigEndian
                    var packet = Data(bytes: &header, count: 4)
                    packet.append(frame)
                    framed = packet
                }
                client.enqueue(framed!, frameBytes: frame.count)
                client.drainSendQueue()
            case .vz:
                client.enqueue(frame, frameBytes: frame.count)
                client.drainSendQueue()
            case .control:
                break
            }
        }
    }

    private static func key(_ frame: Data, offset: Int) -> UInt64 {
        let start = frame.startIndex + offset
        return frame[start..<start + 6].reduce(0) { $0 << 8 | UInt64($1) }
    }

    private static func isMulticast(_ key: UInt64) -> Bool {
        (key >> 40) & 0x01 != 0
    }

    private static func string(fromKey key: UInt64) -> String {
        MACAddress.string(from: (0..<6).map { UInt8(truncatingIfNeeded: key >> (40 - 8 * $0)) })
    }
}
