//
//  IsolatedNetworkDHCPv6.swift
//  VirtualMaschine
//

import Foundation

nonisolated struct DHCPv6Lease: Sendable {
    var duid: String
    var ip: String
    var expiresAt: Date
}

/// Not thread safe: the owning network confines all access to its queue.
nonisolated final class IsolatedNetworkDHCPv6RAService {
    /// RFC 8415 limits a DUID to 128 octets plus its 2 octet type code.
    private static let maximumDUIDLength = 130
    private static let leaseSeconds: TimeInterval = 3600
    private static let offerSeconds: TimeInterval = 60

    private let config: IsolatedNetworkConfiguration
    private let serverMAC: [UInt8]
    private let linkLocalIP: [UInt8] // 16 bytes
    private let prefix: [UInt8] // 16 bytes
    private let prefixLen: UInt8
    private var leasesByDUID: [Data: (ip: [UInt8], expiresAt: Date)] = [:]
    private var usedIPs: Set<Data> = []
    /// Addresses a client found to be taken, with the end of their quarantine.
    private var declinedIPs: [Data: Date] = [:]

    init?(config: IsolatedNetworkConfiguration) {
        guard config.dhcpV6Enabled || config.raEnabled else { return nil }
        guard let prefix = Self.parseIPv6(config.dhcpV6Prefix) else { return nil }
        self.config = config
        // Stable per network, so clients keep recognising the server after a restart.
        self.serverMAC = config.serverMAC(offset: 6)
        self.linkLocalIP = Self.linkLocal(fromMAC: serverMAC)
        self.prefix = prefix
        self.prefixLen = UInt8(max(0, min(128, config.dhcpV6PrefixLength)))
    }

    func handle(frame: Data) -> [Data] {
        guard let packet = IPv6Packet.parseEthernet(frame: frame) else { return [] }
        var replies: [Data] = []

        // Router Solicitation -> RA
        if config.raEnabled, packet.nextHeader == 58, let icmp = packet.icmp, icmp.type == 133 {
            if packet.srcIP.allSatisfy({ $0 == 0 }) {
                // A solicitation from the unspecified address is answered to all nodes.
                if let ra = periodicRA() { replies.append(ra) }
            } else {
                replies.append(buildRA(dstMAC: packet.srcMAC, dstIP: packet.srcIP))
            }
        }

        // DHCPv6 (UDP client 546 -> server 547)
        if config.dhcpV6Enabled, packet.nextHeader == 17, let udp = packet.udp, udp.srcPort == 546, udp.dstPort == 547 {
            if let reply = handleDHCPv6(packet: packet, udpPayload: udp.payload) {
                replies.append(reply)
            }
        }

        return replies
    }

    func periodicRA() -> Data? {
        guard config.raEnabled else { return nil }
        // All-nodes multicast ff02::1, 33:33:00:00:00:01
        let dstMAC: [UInt8] = [0x33, 0x33, 0x00, 0x00, 0x00, 0x01]
        let dstIP = Self.parseIPv6("ff02::1")!
        return buildRA(dstMAC: dstMAC, dstIP: dstIP)
    }

    /// Carries the leases of a replaced service over if they belong to the same prefix.
    func adoptLeases(from other: IsolatedNetworkDHCPv6RAService) {
        guard other.prefix.prefix(14) == prefix.prefix(14) else { return }
        leasesByDUID = other.leasesByDUID
        usedIPs = other.usedIPs
        declinedIPs = other.declinedIPs
    }

    func activeLeaseCount() -> Int {
        let now = Date()
        return leasesByDUID.values.filter { $0.expiresAt > now }.count
    }

    func activeLeases() -> [DHCPv6Lease] {
        let now = Date()
        return leasesByDUID.compactMap { duid, value in
            guard value.expiresAt > now else { return nil }
            return DHCPv6Lease(
                duid: duid.map { String(format: "%02x", $0) }.joined(),
                ip: Self.ipv6String(value.ip),
                expiresAt: value.expiresAt
            )
        }.sorted { $0.ip < $1.ip }
    }

    private static func ipv6String(_ bytes: [UInt8]) -> String {
        guard bytes.count == 16 else { return "::" }
        var parts: [String] = []
        for i in stride(from: 0, to: 16, by: 2) {
            let v = (UInt16(bytes[i]) << 8) | UInt16(bytes[i + 1])
            parts.append(String(format: "%x", v))
        }
        // Simple compression of longest zero run
        var bestStart: Int? = nil
        var bestLen = 0
        var i = 0
        while i < 8 {
            if parts[i] == "0" {
                var j = i
                while j < 8 && parts[j] == "0" { j += 1 }
                let len = j - i
                if len > bestLen { bestLen = len; bestStart = i }
                i = j
            } else { i += 1 }
        }
        if let s = bestStart, bestLen > 1 {
            let left = parts[..<s].joined(separator: ":")
            let right = parts[(s+bestLen)...].joined(separator: ":")
            if s == 0 && s + bestLen == 8 { return "::" }
            if s == 0 { return "::" + right }
            if s + bestLen == 8 { return left + "::" }
            return left + "::" + right
        }
        return parts.joined(separator: ":")
    }

    private func buildRA(dstMAC: [UInt8], dstIP: [UInt8]) -> Data {
        var icmp = [UInt8]()
        icmp.append(134) // RA
        icmp.append(0) // code
        icmp.append(0); icmp.append(0) // checksum placeholder
        icmp.append(64) // cur hop limit
        // flags: M/O as configured. No default route (router lifetime 0).
        var flags: UInt8 = 0
        if config.dhcpV6Enabled { flags |= 0x80 } // M
        // O can be set if you want other config; keep 0 for isolation
        icmp.append(flags)
        icmp.append(contentsOf: u16(0)) // router lifetime 0 (isolated, no default router)
        icmp.append(contentsOf: u32(0)) // reachable time
        icmp.append(contentsOf: u32(0)) // retrans timer

        // Source LLA option
        icmp.append(1) // type
        icmp.append(1) // length in 8-octet units
        icmp.append(contentsOf: serverMAC)

        // Prefix Information option (SLAAC)
        icmp.append(3) // type
        icmp.append(4) // length (32 bytes)
        icmp.append(prefixLen)
        var pflags: UInt8 = 0x80 // L
        pflags |= 0x40 // A (SLAAC)
        icmp.append(pflags)
        icmp.append(contentsOf: u32(3600)) // valid lifetime
        icmp.append(contentsOf: u32(1800)) // preferred lifetime
        icmp.append(contentsOf: u32(0)) // reserved
        icmp.append(contentsOf: prefix) // prefix

        // checksum
        let csum = icmpv6Checksum(src: linkLocalIP, dst: dstIP, payload: icmp)
        icmp[2] = UInt8((csum >> 8) & 0xff)
        icmp[3] = UInt8(csum & 0xff)

        return IPv6Packet.buildEthernet(srcMAC: serverMAC, dstMAC: dstMAC, srcIP: linkLocalIP, dstIP: dstIP, nextHeader: 58, payload: icmp)
    }

    private func handleDHCPv6(packet: IPv6Packet, udpPayload: Data) -> Data? {
        let bytes = [UInt8](udpPayload)
        guard bytes.count >= 4 else { return nil }
        let msgType = bytes[0]
        let xid = Array(bytes[1..<4])
        let options = Self.parseOptions(Array(bytes[4...]))

        // CLIENTID is optional for INFORMATION-REQUEST only.
        let clientDUID = options[1]
        if let clientDUID, clientDUID.count > Self.maximumDUIDLength { return nil }
        guard clientDUID != nil || msgType == 11 else { return nil }

        let serverDUID = serverDUID()
        // Messages naming a server must be discarded by all other servers.
        if [3, 5, 8, 9].contains(msgType), let requested = options[2], requested != serverDUID { return nil }

        let duid = Data(clientDUID ?? [])
        let responseType: UInt8
        var status: (code: UInt16, message: String)?
        var assignsAddress = false
        switch msgType {
        case 1: // SOLICIT -> ADVERTISE
            responseType = 2
            assignsAddress = true
        case 3, 5, 6: // REQUEST/RENEW/REBIND -> REPLY
            responseType = 7
            assignsAddress = true
        case 4: // CONFIRM -> status only
            let addresses = Self.requestedAddresses(in: options[3])
            guard !addresses.isEmpty else { return nil }
            responseType = 7
            let onLink = addresses.allSatisfy { $0.prefix(8) == prefix.prefix(8) }
            status = onLink ? (0, "On link") : (4, "Not on link")
        case 8: // RELEASE
            releaseLease(for: duid)
            responseType = 7
            status = (0, "Released")
        case 9: // DECLINE
            if let lease = leasesByDUID[duid] { declinedIPs[Data(lease.ip)] = Date().addingTimeInterval(600) }
            releaseLease(for: duid)
            responseType = 7
            status = (0, "Declined")
        case 11: // INFORMATION-REQUEST -> REPLY
            responseType = 7
        default:
            return nil
        }

        var respOptions: [(UInt16, [UInt8])] = []
        respOptions.append((2, serverDUID)) // SERVERID
        if let clientDUID {
            respOptions.append((1, clientDUID)) // CLIENTID
        }
        if let status {
            respOptions.append((13, u16(status.code) + Array(status.message.utf8)))
        }

        // IA_NA handling
        if assignsAddress, let ia = options[3], ia.count >= 12 {
            let iaid = Array(ia[0..<4])
            let assigned = allocateAddress(for: duid, confirm: responseType == 7)
            var iaValue = [UInt8]()
            iaValue.append(contentsOf: iaid)
            iaValue.append(contentsOf: u32(0)) // T1
            iaValue.append(contentsOf: u32(0)) // T2
            if let assigned {
                // IA Address option (5)
                var addrOpt = [UInt8]()
                addrOpt.append(contentsOf: assigned)
                addrOpt.append(contentsOf: u32(3600)) // preferred
                addrOpt.append(contentsOf: u32(3600)) // valid
                var iaAddrWrapped = [UInt8]()
                iaAddrWrapped.append(contentsOf: u16(5))
                iaAddrWrapped.append(contentsOf: u16(UInt16(addrOpt.count)))
                iaAddrWrapped.append(contentsOf: addrOpt)
                iaValue.append(contentsOf: iaAddrWrapped)
            } else {
                // Status Code NoAddrsAvail (2)
                let msg = Array("No addresses available".utf8)
                var status = [UInt8]()
                status.append(contentsOf: u16(2))
                status.append(contentsOf: msg)
                var wrapped = [UInt8]()
                wrapped.append(contentsOf: u16(13))
                wrapped.append(contentsOf: u16(UInt16(status.count)))
                wrapped.append(contentsOf: status)
                iaValue.append(contentsOf: wrapped)
            }
            respOptions.append((3, iaValue))
        }

        // No DNS, no NTP, no domain search (isolated)

        var dhcp = [UInt8]()
        dhcp.append(responseType)
        dhcp.append(contentsOf: xid)
        for (code, value) in respOptions {
            dhcp.append(contentsOf: u16(code))
            dhcp.append(contentsOf: u16(UInt16(value.count)))
            dhcp.append(contentsOf: value)
        }

        // UDP/IPv6 reply
        let srcIP = linkLocalIP
        let dstIP = packet.srcIP
        let udp = Self.buildUDP(srcPort: 547, dstPort: 546, srcIP: srcIP, dstIP: dstIP, payload: dhcp)
        return IPv6Packet.buildEthernet(srcMAC: serverMAC, dstMAC: packet.srcMAC, srcIP: srcIP, dstIP: dstIP, nextHeader: 17, payload: udp)
    }

    private func releaseLease(for duid: Data) {
        guard let lease = leasesByDUID.removeValue(forKey: duid) else { return }
        usedIPs.remove(Data(lease.ip))
    }

    /// Addresses listed in the IA Address options of an IA_NA option.
    private static func requestedAddresses(in ia: [UInt8]?) -> [[UInt8]] {
        guard let ia, ia.count > 12 else { return [] }
        var addresses: [[UInt8]] = []
        var i = 12
        while i + 4 <= ia.count {
            let code = UInt16(ia[i]) << 8 | UInt16(ia[i + 1])
            let length = Int(UInt16(ia[i + 2]) << 8 | UInt16(ia[i + 3]))
            i += 4
            guard i + length <= ia.count else { break }
            if code == 5, length >= 16 { addresses.append(Array(ia[i..<(i + 16)])) }
            i += length
        }
        return addresses
    }

    /// `confirm` grants a full lease; otherwise the address is only held for a short offer.
    private func allocateAddress(for duid: Data, confirm: Bool) -> [UInt8]? {
        let now = Date()
        leasesByDUID = leasesByDUID.filter { $0.value.expiresAt > now }
        declinedIPs = declinedIPs.filter { $0.value > now }
        usedIPs = Set(leasesByDUID.values.map { Data($0.ip) }).union(declinedIPs.keys)
        let expiresAt = now.addingTimeInterval(confirm ? Self.leaseSeconds : Self.offerSeconds)
        if let existing = leasesByDUID[duid] {
            // Every confirmation renews the lifetime announced to the client.
            leasesByDUID[duid] = (ip: existing.ip, expiresAt: max(existing.expiresAt, expiresAt))
            return existing.ip
        }
        for host: UInt16 in 0x100...0x1fff {
            var ip = prefix
            ip[14] = UInt8((host >> 8) & 0xff)
            ip[15] = UInt8(host & 0xff)
            let data = Data(ip)
            if !usedIPs.contains(data) {
                leasesByDUID[duid] = (ip: ip, expiresAt: expiresAt)
                usedIPs.insert(data)
                return ip
            }
        }
        return nil
    }

    private func serverDUID() -> [UInt8] {
        // DUID-LL (type 3) + hw type ethernet (1) + MAC
        var d = [UInt8]()
        d.append(contentsOf: u16(3))
        d.append(contentsOf: u16(1))
        d.append(contentsOf: serverMAC)
        return d
    }

    private nonisolated static func parseOptions(_ bytes: [UInt8]) -> [UInt16: [UInt8]] {
        var out: [UInt16: [UInt8]] = [:]
        var i = 0
        while i + 4 <= bytes.count {
            let code = UInt16(bytes[i]) << 8 | UInt16(bytes[i + 1])
            let len = Int(UInt16(bytes[i + 2]) << 8 | UInt16(bytes[i + 3]))
            i += 4
            guard i + len <= bytes.count else { break }
            out[code] = Array(bytes[i..<(i + len)])
            i += len
        }
        return out
    }

    private nonisolated static func buildUDP(srcPort: UInt16, dstPort: UInt16, srcIP: [UInt8], dstIP: [UInt8], payload: [UInt8]) -> [UInt8] {
        let len = UInt16(8 + payload.count)
        var udp = [UInt8]()
        udp.append(contentsOf: u16(srcPort))
        udp.append(contentsOf: u16(dstPort))
        udp.append(contentsOf: u16(len))
        udp.append(contentsOf: [0, 0]) // checksum placeholder
        udp.append(contentsOf: payload)
        let csum = udp6Checksum(src: srcIP, dst: dstIP, udp: udp)
        udp[6] = UInt8((csum >> 8) & 0xff)
        udp[7] = UInt8(csum & 0xff)
        return udp
    }

    nonisolated static func parseIPv6(_ string: String) -> [UInt8]? {
        let s = string.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.isEmpty { return nil }
        // Very small parser for common forms used in our config.
        let parts = s.split(separator: "::", omittingEmptySubsequences: false)
        var head: [UInt16] = []
        var tail: [UInt16] = []
        func parseSide(_ side: Substring) -> [UInt16]? {
            if side.isEmpty { return [] }
            var out: [UInt16] = []
            for p in side.split(separator: ":", omittingEmptySubsequences: false) {
                guard let v = UInt16(p, radix: 16) else { return nil }
                out.append(v)
            }
            return out
        }
        if parts.count == 1 {
            guard let h = parseSide(parts[0]), h.count == 8 else { return nil }
            head = h
        } else if parts.count == 2 {
            guard let h = parseSide(parts[0]), let t = parseSide(parts[1]) else { return nil }
            head = h; tail = t
            let missing = 8 - (head.count + tail.count)
            guard missing >= 0 else { return nil }
            head.append(contentsOf: [UInt16](repeating: 0, count: missing))
            head.append(contentsOf: tail)
        } else {
            return nil
        }
        guard head.count == 8 else { return nil }
        var bytes: [UInt8] = []
        for v in head { bytes.append(UInt8((v >> 8) & 0xff)); bytes.append(UInt8(v & 0xff)) }
        return bytes
    }

    private nonisolated static func linkLocal(fromMAC mac: [UInt8]) -> [UInt8] {
        var ip = [UInt8](repeating: 0, count: 16)
        ip[0] = 0xfe; ip[1] = 0x80
        // EUI-64 from MAC
        let m = mac.count == 6 ? mac : [0x02,0x00,0x00,0x00,0x00,0x01]
        ip[8] = m[0] ^ 0x02
        ip[9] = m[1]
        ip[10] = m[2]
        ip[11] = 0xff
        ip[12] = 0xfe
        ip[13] = m[3]
        ip[14] = m[4]
        ip[15] = m[5]
        return ip
    }
}

nonisolated private struct IPv6Packet: Sendable {
    let srcMAC: [UInt8]
    let dstMAC: [UInt8]
    let srcIP: [UInt8]
    let dstIP: [UInt8]
    let nextHeader: UInt8
    let payload: [UInt8]
    var icmp: (type: UInt8, code: UInt8)? {
        guard nextHeader == 58, payload.count >= 2 else { return nil }
        return (payload[0], payload[1])
    }
    var udp: (srcPort: UInt16, dstPort: UInt16, payload: Data)? {
        guard nextHeader == 17, payload.count >= 8 else { return nil }
        let sp = UInt16(payload[0]) << 8 | UInt16(payload[1])
        let dp = UInt16(payload[2]) << 8 | UInt16(payload[3])
        let len = Int(UInt16(payload[4]) << 8 | UInt16(payload[5]))
        guard payload.count >= len, len >= 8 else { return nil }
        return (sp, dp, Data(payload[8..<len]))
    }

    /// Parses an IPv6 frame. All lengths are guest controlled and must be checked before use.
    static func parseEthernet(frame: Data) -> IPv6Packet? {
        // Cheap checks before copying: IPv6 ethertype carrying ICMPv6 or UDP to the DHCPv6 server.
        let start = frame.startIndex
        guard frame.count >= 54,
              frame[start + 12] == 0x86, frame[start + 13] == 0xDD,
              frame[start + 20] == 58
                || (frame[start + 20] == 17 && frame.count >= 62 && frame[start + 56] == 0x02 && frame[start + 57] == 0x23)
        else { return nil }
        let bytes = [UInt8](frame)
        let dstMAC = Array(bytes[0..<6])
        let srcMAC = Array(bytes[6..<12])
        let ip = Array(bytes[14...])
        guard ip.count >= 40 else { return nil }
        let ver = ip[0] >> 4
        guard ver == 6 else { return nil }
        let payloadLen = Int(UInt16(ip[4]) << 8 | UInt16(ip[5]))
        let nextHeader = ip[6]
        let srcIP = Array(ip[8..<24])
        let dstIP = Array(ip[24..<40])
        guard ip.count >= 40 + payloadLen else { return nil }
        let payload = Array(ip[40..<(40 + payloadLen)])
        return IPv6Packet(srcMAC: srcMAC, dstMAC: dstMAC, srcIP: srcIP, dstIP: dstIP, nextHeader: nextHeader, payload: payload)
    }

    static func buildEthernet(srcMAC: [UInt8], dstMAC: [UInt8], srcIP: [UInt8], dstIP: [UInt8], nextHeader: UInt8, payload: [UInt8]) -> Data {
        var frame = [UInt8]()
        frame.append(contentsOf: dstMAC.prefix(6))
        frame.append(contentsOf: srcMAC.prefix(6))
        frame.append(contentsOf: [0x86, 0xDD])
        // IPv6 header
        frame.append(0x60) // v6
        frame.append(contentsOf: [0, 0, 0])
        frame.append(contentsOf: u16(UInt16(payload.count)))
        frame.append(nextHeader)
        frame.append(255) // hop limit (required by NDP/DHCPv6)
        frame.append(contentsOf: srcIP.prefix(16))
        frame.append(contentsOf: dstIP.prefix(16))
        frame.append(contentsOf: payload)
        return Data(frame)
    }
}

nonisolated private func u16(_ v: UInt16) -> [UInt8] { [UInt8((v >> 8) & 0xff), UInt8(v & 0xff)] }
nonisolated private func u32(_ v: UInt32) -> [UInt8] { [UInt8((v >> 24) & 0xff), UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)] }

nonisolated private func checksumSum(_ bytes: [UInt8]) -> UInt32 {
    var sum: UInt32 = 0
    var i = 0
    while i + 1 < bytes.count {
        sum += UInt32(bytes[i]) << 8 | UInt32(bytes[i + 1])
        i += 2
    }
    if i < bytes.count {
        sum += UInt32(bytes[i]) << 8
    }
    return sum
}

nonisolated private func finishChecksum(_ sum: UInt32) -> UInt16 {
    var s = sum
    while (s >> 16) != 0 { s = (s & 0xffff) + (s >> 16) }
    return ~UInt16(s & 0xffff)
}

nonisolated private func ipv6UpperLayerChecksum(src: [UInt8], dst: [UInt8], nextHeader: UInt8, payload: [UInt8], zeroChecksumAt: Int) -> UInt16 {
    var sum: UInt32 = 0
    sum += checksumSum(src)
    sum += checksumSum(dst)
    let len = UInt32(payload.count)
    sum += (len >> 16) & 0xffff
    sum += len & 0xffff
    // next header as 32-bit (zero + zero + zero + nh)
    sum += UInt32(nextHeader)
    var p = payload
    if zeroChecksumAt + 1 < p.count {
        p[zeroChecksumAt] = 0
        p[zeroChecksumAt + 1] = 0
    }
    sum += checksumSum(p)
    return finishChecksum(sum)
}

nonisolated private func icmpv6Checksum(src: [UInt8], dst: [UInt8], payload: [UInt8]) -> UInt16 {
    return ipv6UpperLayerChecksum(src: src, dst: dst, nextHeader: 58, payload: payload, zeroChecksumAt: 2)
}

nonisolated private func udp6Checksum(src: [UInt8], dst: [UInt8], udp: [UInt8]) -> UInt16 {
    let c = ipv6UpperLayerChecksum(src: src, dst: dst, nextHeader: 17, payload: udp, zeroChecksumAt: 6)
    return c == 0 ? 0xffff : c
}
