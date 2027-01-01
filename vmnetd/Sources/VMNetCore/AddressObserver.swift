import Foundation

public struct LeaseObservation: Codable, Sendable {
    public var mac: String
    public var ipv4: [String]
    public var ipv6: [String]
    public var sources: [String]
    public var clientID: String?
    public var clientName: String?
    public var hostname: String?
    public var lastSeen: String
    /// Last sighting per address in `ipv4`/`ipv6`.
    public var addressLastSeen: [String: String]
}

private struct Address {
    var lastSeen: Date
    var fromDHCP: Bool
}

private struct LeaseRecord {
    var ipv4: [String: Address] = [:]
    var ipv6: [String: Address] = [:]
    var sources: Set<String> = []
    var clientID: String?
    var clientName: String?
    var hostname: String?
    var lastSeen: Date
}

/// Passively collects the addresses used by each MAC. The data comes from guests and is a
/// hint, not an authoritative lease table.
public final class AddressObserver: @unchecked Sendable {
    private let lock = NSLock()
    private var records: [UInt64: LeaseRecord] = [:] // keyed by MAC
    private let iso = ISO8601DateFormatter()
    private let agingSeconds: TimeInterval
    private let maxRecords: Int
    private let maxAddressesPerFamily: Int
    private let now: @Sendable () -> Date

    public init(
        agingSeconds: TimeInterval = 3600,
        maxRecords: Int = 1024,
        maxAddressesPerFamily: Int = 16,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.agingSeconds = agingSeconds
        self.maxRecords = maxRecords
        self.maxAddressesPerFamily = maxAddressesPerFamily
        self.now = now
    }

    /// `clientID` is nil for frames coming from vmnet (host, gateway, DHCP server, LAN).
    public func observe(frame: Data, clientID: UUID? = nil, clientName: String? = nil) {
        guard frame.count >= 14 else { return }
        let frame = frame.startIndex == 0 ? frame : Data(frame)
        if isMulticastMAC(frame[6]) { return }
        let srcMAC = macKey(frame, offset: 6)

        let etherType = (UInt16(frame[12]) << 8) | UInt16(frame[13])
        var result = ParseResult()

        switch etherType {
        case 0x0806: // ARP
            if let ip = parseARP(frame: frame) {
                result.ipv4.append(ip)
                result.sources.insert("arp")
            }
        case 0x0800: // IPv4
            result = parseIPv4(frame: frame)
        case 0x86DD: // IPv6
            result = parseIPv6(frame: frame)
        default:
            break
        }

        var mac = srcMAC
        if let dhcp = result.dhcp {
            // chaddr is chosen by the sender. Guests may only describe themselves, and a
            // guest posing as a DHCP server is ignored.
            if clientID != nil && (dhcp.isReply || dhcp.clientMAC != srcMAC) { return }
            if clientID == nil && !dhcp.isReply && dhcp.clientMAC != srcMAC { return }
            if isMulticastMAC(UInt8(truncatingIfNeeded: dhcp.clientMAC >> 40)) { return }
            mac = dhcp.clientMAC
        }

        let time = now()
        lock.lock()
        defer { lock.unlock() }

        var rec: LeaseRecord
        if let existing = records[mac] {
            rec = existing
        } else {
            // avoid noisy empty records
            guard !result.ipv4.isEmpty || !result.ipv6.isEmpty || result.hostname != nil else { return }
            makeRoomLocked(at: time)
            rec = LeaseRecord(lastSeen: time)
        }

        rec.lastSeen = time
        // Ordinary traffic keeps a known address alive without adding routed addresses.
        if let source = result.ipv4Source, rec.ipv4[source] != nil {
            rec.ipv4[source]?.lastSeen = time
        }
        if mac == srcMAC {
            if let clientID { rec.clientID = clientID.uuidString }
            if let clientName { rec.clientName = clientName }
        }
        if result.dhcp?.isAck == true && !result.ipv4.isEmpty {
            // A new lease replaces the previously leased address.
            rec.ipv4 = rec.ipv4.filter { !$0.value.fromDHCP }
        }
        for ip in result.ipv4 {
            add(ip, to: &rec.ipv4, at: time, fromDHCP: result.dhcp != nil)
        }
        for ip in result.ipv6 {
            add(ip, to: &rec.ipv6, at: time, fromDHCP: false)
        }
        if let hostname = result.hostname, !hostname.isEmpty { rec.hostname = hostname }
        rec.sources.formUnion(result.sources)
        rec.sources.insert("observed")
        records[mac] = rec
    }

    public func snapshot() -> [LeaseObservation] {
        lock.lock()
        defer { lock.unlock() }
        expireLocked(at: now())
        return records.map { mac, rec in
            let addresses = rec.ipv4.merging(rec.ipv6) { first, _ in first }
            return LeaseObservation(
                mac: MACAddress.string(from: (0..<6).map { UInt8(truncatingIfNeeded: mac >> (40 - 8 * $0)) }),
                ipv4: rec.ipv4.keys.sorted(),
                ipv6: rec.ipv6.keys.sorted(),
                sources: rec.sources.sorted(),
                clientID: rec.clientID,
                clientName: rec.clientName,
                hostname: rec.hostname,
                lastSeen: iso.string(from: rec.lastSeen),
                addressLastSeen: addresses.mapValues { iso.string(from: $0.lastSeen) }
            )
        }.sorted { $0.mac < $1.mac }
    }

    // MARK: - Table maintenance

    private func add(_ ip: String, to table: inout [String: Address], at time: Date, fromDHCP: Bool) {
        if table[ip] == nil, table.count >= maxAddressesPerFamily,
           let oldest = table.min(by: { $0.value.lastSeen < $1.value.lastSeen }) {
            table.removeValue(forKey: oldest.key)
        }
        table[ip] = Address(lastSeen: time, fromDHCP: fromDHCP || table[ip]?.fromDHCP == true)
    }

    private func expireLocked(at time: Date) {
        records = records.filter { time.timeIntervalSince($0.value.lastSeen) <= agingSeconds }
        for (mac, rec) in records {
            records[mac]?.ipv4 = rec.ipv4.filter { time.timeIntervalSince($0.value.lastSeen) <= agingSeconds }
            records[mac]?.ipv6 = rec.ipv6.filter { time.timeIntervalSince($0.value.lastSeen) <= agingSeconds }
        }
    }

    private func makeRoomLocked(at time: Date) {
        guard records.count >= maxRecords else { return }
        expireLocked(at: time)
        guard records.count >= maxRecords else { return }
        // Evict vmnet-side (LAN) records before those of local clients.
        let oldest = records.min { a, b in
            let aLocal = a.value.clientID != nil, bLocal = b.value.clientID != nil
            if aLocal != bLocal { return !aLocal }
            return a.value.lastSeen < b.value.lastSeen
        }
        if let oldest { records.removeValue(forKey: oldest.key) }
    }

    // MARK: - Parsers

    private func isMulticastMAC(_ firstByte: UInt8) -> Bool {
        (firstByte & 0x01) != 0
    }

    private func parseARP(frame: Data) -> String? {
        // Ethernet(14) + ARP. For IPv4 over Ethernet: htype=1, ptype=0x0800, hlen=6, plen=4
        let off = 14
        guard frame.count >= off + 28 else { return nil }
        let htype = UInt16(frame[off]) << 8 | UInt16(frame[off + 1])
        let ptype = UInt16(frame[off + 2]) << 8 | UInt16(frame[off + 3])
        let hlen = Int(frame[off + 4])
        let plen = Int(frame[off + 5])
        guard htype == 1, ptype == 0x0800, hlen == 6, plen == 4 else { return nil }
        // sender MAC at off+8, sender IP at off+14
        let ipOff = off + 8 + hlen
        guard frame.count >= ipOff + plen else { return nil }
        let ip = ipv4String(frame, offset: ipOff)
        if ip == "0.0.0.0" { return nil }
        return ip
    }

    private struct DHCPInfo {
        var isReply: Bool
        var isAck: Bool
        var clientMAC: UInt64
    }

    private struct ParseResult {
        var ipv4: [String] = []
        var ipv6: [String] = []
        var sources: Set<String> = []
        var hostname: String? = nil
        var dhcp: DHCPInfo? = nil
        var ipv4Source: String? = nil
    }

    private func parseIPv4(frame: Data) -> ParseResult {
        var result = ParseResult()
        let off = 14
        guard frame.count >= off + 20 else { return result }
        let vihl = frame[off]
        let version = vihl >> 4
        let ihl = Int(vihl & 0x0F) * 4
        guard version == 4, ihl >= 20, frame.count >= off + ihl else { return result }
        let proto = frame[off + 9]
        // don't attribute normal routed src IP blindly; it only refreshes known addresses
        result.ipv4Source = ipv4String(frame, offset: off + 12)

        guard proto == 17 else { return result } // UDP
        let udpOff = off + ihl
        guard frame.count >= udpOff + 8 else { return result }
        let srcPort = UInt16(frame[udpOff]) << 8 | UInt16(frame[udpOff + 1])
        let dstPort = UInt16(frame[udpOff + 2]) << 8 | UInt16(frame[udpOff + 3])
        let udpLen = Int(UInt16(frame[udpOff + 4]) << 8 | UInt16(frame[udpOff + 5]))
        guard udpLen >= 8, frame.count >= udpOff + udpLen else { return result }
        let payloadOff = udpOff + 8
        let payloadLen = udpLen - 8

        // DHCPv4: client 68 <-> server 67
        if (srcPort == 68 && dstPort == 67) || (srcPort == 67 && dstPort == 68) {
            let dhcp = parseDHCPv4(frame: frame, offset: payloadOff, length: payloadLen)
            result.ipv4.append(contentsOf: dhcp.ipv4)
            result.sources.formUnion(dhcp.sources)
            result.hostname = dhcp.hostname
            result.dhcp = dhcp.dhcp
        }
        return result
    }

    private func parseDHCPv4(frame: Data, offset: Int, length: Int) -> ParseResult {
        var result = ParseResult()
        guard length >= 240 else { return result } // BOOTP min
        guard frame.count >= offset + 240 else { return result }
        let op = frame[offset] // 1=request, 2=reply
        let htype = frame[offset + 1]
        let hlen = Int(frame[offset + 2])
        guard htype == 1, hlen == 6, op == 1 || op == 2 else { return result }

        let yiaddr = ipv4String(frame, offset: offset + 16) // your (client) IP
        let ciaddr = ipv4String(frame, offset: offset + 12)
        let chaddrMAC = macKey(frame, offset: offset + 28)
        // options start at offset + 236: magic cookie 63 82 53 63
        let optionsOff = offset + 236
        guard frame.count >= optionsOff + 4 else { return result }
        let cookie = [frame[optionsOff], frame[optionsOff+1], frame[optionsOff+2], frame[optionsOff+3]]
        guard cookie == [99, 130, 83, 99] else { return result }

        var msgType: UInt8? = nil
        var hostname: String? = nil
        var i = optionsOff + 4
        let end = offset + length
        while i < end && i < frame.count {
            let code = frame[i]
            i += 1
            if code == 255 { break } // end
            if code == 0 { continue } // pad
            guard i < end, i < frame.count else { break }
            let len = Int(frame[i])
            i += 1
            guard i + len <= end, i + len <= frame.count else { break }
            let valOff = i
            switch code {
            case 53: // DHCP message type
                if len >= 1 { msgType = frame[valOff] }
            case 12: // hostname
                if len > 0 {
                    hostname = String(data: frame[valOff..<(valOff+len)], encoding: .utf8)?
                        .trimmingCharacters(in: .controlCharacters)
                }
            default:
                break
            }
            i += len
        }

        result.sources.insert("dhcpv4")
        // Only an ACK proves that the address is in use; OFFER and REQUEST may still fail.
        let isAck = op == 2 && msgType == 5
        if isAck {
            if yiaddr != "0.0.0.0" { result.ipv4.append(yiaddr) }
            else if ciaddr != "0.0.0.0" { result.ipv4.append(ciaddr) } // reply to INFORM
        }
        result.hostname = hostname
        result.dhcp = DHCPInfo(isReply: op == 2, isAck: isAck, clientMAC: chaddrMAC)
        return result
    }

    private func macKey(_ data: Data, offset: Int) -> UInt64 {
        guard data.count >= offset + 6 else { return 0 }
        return data[offset..<offset + 6].reduce(0) { $0 << 8 | UInt64($1) }
    }

    private func parseIPv6(frame: Data) -> ParseResult {
        var result = ParseResult()
        let off = 14
        guard frame.count >= off + 40 else { return result }
        let v = frame[off] >> 4
        guard v == 6 else { return result }
        let nextHeader = frame[off + 6]
        let src = ipv6String(frame, offset: off + 8)
        if isUsableIPv6Source(src) {
            result.ipv6.append(src)
            result.sources.insert("ndp")
        }

        // Walk simple fixed-header case (no extension headers) for ICMPv6/DHCPv6.
        var nh = nextHeader
        var payloadOff = off + 40
        // Minimal extension-header skip for common case (fragment not handled)
        var hops = 0
        while hops < 4 {
            if nh == 58 || nh == 17 { break }
            // Hop-by-hop (0), Routing (43), Dest opts (60)
            if nh == 0 || nh == 43 || nh == 60 {
                guard frame.count >= payloadOff + 8 else { return result }
                let hdrLen = (Int(frame[payloadOff + 1]) + 1) * 8
                nh = frame[payloadOff]
                payloadOff += hdrLen
                hops += 1
                continue
            }
            break
        }

        if nh == 58 { // ICMPv6
            guard frame.count >= payloadOff + 4 else { return result }
            let type = frame[payloadOff]
            // 134 Router Advertisement, 135 Neighbor Solicitation, 136 Neighbor Advertisement
            if type == 136 { // NA: target address at payloadOff+8
                if frame.count >= payloadOff + 24 {
                    let target = ipv6String(frame, offset: payloadOff + 8)
                    if isUsableIPv6Source(target) {
                        result.ipv6.append(target)
                        result.sources.insert("ndp")
                    }
                }
            } else if type == 134 {
                result.sources.insert("ra")
            }
        } else if nh == 17 { // UDP, maybe DHCPv6
            guard frame.count >= payloadOff + 8 else { return result }
            let srcPort = UInt16(frame[payloadOff]) << 8 | UInt16(frame[payloadOff + 1])
            let dstPort = UInt16(frame[payloadOff + 2]) << 8 | UInt16(frame[payloadOff + 3])
            let udpLen = Int(UInt16(frame[payloadOff + 4]) << 8 | UInt16(frame[payloadOff + 5]))
            if (srcPort == 546 || srcPort == 547 || dstPort == 546 || dstPort == 547), udpLen >= 8 {
                result.sources.insert("dhcpv6")
                // DHCPv6 message parsing could extract IA_NA addresses; keep minimal for now.
            }
        }

        return result
    }

    private func ipv4String(_ data: Data, offset: Int) -> String {
        guard data.count >= offset + 4 else { return "0.0.0.0" }
        return "\(data[offset]).\(data[offset+1]).\(data[offset+2]).\(data[offset+3])"
    }

    private func ipv6String(_ data: Data, offset: Int) -> String {
        guard data.count >= offset + 16 else { return "::" }
        var parts: [String] = []
        for i in 0..<8 {
            let v = (UInt16(data[offset + i*2]) << 8) | UInt16(data[offset + i*2 + 1])
            parts.append(String(format: "%x", v))
        }
        // simple compression of longest zero run
        var bestStart: Int? = nil
        var bestLen = 0
        var curStart: Int? = nil
        var curLen = 0
        for i in 0..<8 {
            let isZero = parts[i] == "0"
            if isZero {
                if curStart == nil { curStart = i; curLen = 0 }
                curLen += 1
                if curLen > bestLen { bestLen = curLen; bestStart = curStart }
            } else {
                curStart = nil; curLen = 0
            }
        }
        if let bs = bestStart, bestLen >= 2 {
            let left = parts[0..<bs].joined(separator: ":")
            let right = parts[(bs+bestLen)..<8].joined(separator: ":")
            if bs == 0 && bs + bestLen == 8 { return "::" }
            if bs == 0 { return "::" + right }
            if bs + bestLen == 8 { return left + "::" }
            return left + "::" + right
        }
        return parts.joined(separator: ":")
    }

    private func isUsableIPv6Source(_ ip: String) -> Bool {
        if ip == "::" { return false }
        if ip.lowercased().hasPrefix("ff") { return false } // multicast
        return true
    }
}
