//
//  IsolatedNetworkDHCPv4.swift
//  VirtualMaschine
//

import Foundation

nonisolated struct DHCPLease: Sendable {
    var mac: String
    var ip: UInt32
    var hostname: String?
    var expiresAt: Date
}

/// Not thread safe: the owning network confines all access to its queue.
nonisolated final class IsolatedNetworkDHCPv4Server {
    /// An address held for a client, either offered (short lived) or leased.
    private struct Binding {
        var ip: UInt32
        var hostname: String?
        var expiresAt: Date
        var isOffer: Bool
    }

    /// Bounds the memory a guest can consume by inventing hardware addresses.
    private static let maximumBindings = 4096
    private static let offerSeconds: TimeInterval = 60
    private static let declineSeconds: TimeInterval = 600

    private let serverMAC: [UInt8]
    private let serverIP: UInt32
    private let subnetMask: UInt32
    private let rangeStart: UInt32
    private let rangeEnd: UInt32
    private let gateway: UInt32?
    private let dnsServers: [UInt32]
    private let leaseSeconds: UInt32

    private var bindings: [String: Binding] = [:]
    private var macByIP: [UInt32: String] = [:]
    private var declined: [UInt32: Date] = [:]

    init?(config: IsolatedNetworkConfiguration) {
        guard config.dhcpV4Enabled else { return nil }
        guard let subnet = Self.parseIPv4(config.dhcpV4Subnet),
              let mask = Self.parseIPv4(config.dhcpV4Mask),
              let start = Self.parseIPv4(config.dhcpV4RangeStart),
              let end = Self.parseIPv4(config.dhcpV4RangeEnd),
              start <= end else { return nil }
        // Stable per network, so clients keep recognising the server after a restart.
        self.serverMAC = config.serverMAC(offset: 0)
        self.subnetMask = mask
        self.rangeStart = start
        self.rangeEnd = end
        self.gateway = config.dhcpV4Gateway.flatMap(Self.parseIPv4)
        self.dnsServers = config.dhcpV4DNSServers.compactMap(Self.parseIPv4)
        self.leaseSeconds = UInt32(clamping: max(60, config.dhcpV4LeaseSeconds))
        // Server identifier: gateway if configured, otherwise subnet+1.
        self.serverIP = self.gateway ?? ((subnet & mask) &+ 1)
    }

    func handle(frame: Data) -> [Data] {
        guard let req = DHCPv4Packet.parseEthernet(frame: frame) else { return [] }
        guard let msgType = req.option(53)?.first else { return [] }

        let mac = Self.macString(req.chaddr)
        let requestedIP = req.option(50).flatMap(Self.parseIPv4Bytes)
        let serverID = req.option(54).flatMap(Self.parseIPv4Bytes)

        switch msgType {
        case 1: // DISCOVER
            guard let offerIP = allocateIP(for: mac, requested: requestedIP) else { return [] }
            return [makeReply(request: req, type: 2, yourIP: offerIP)]
        case 3: // REQUEST
            if let serverID, serverID != serverIP {
                // Request is for another server; ignore and free the tentative offer.
                if bindings[mac]?.isOffer == true { unbind(mac) }
                return []
            }
            cleanupExpired()
            guard let ip = selectRequestIP(mac: mac, request: req, requested: requestedIP),
                  isInRange(ip), canAssign(ip: ip, to: mac),
                  bind(mac, to: ip, hostname: req.hostname(), seconds: TimeInterval(leaseSeconds), isOffer: false) else {
                return [makeReply(request: req, type: 6, yourIP: 0)] // NAK
            }
            return [makeReply(request: req, type: 5, yourIP: ip)]
        case 7: // RELEASE
            unbind(mac)
            return []
        case 4: // DECLINE
            // Only the holder of an address may take it out of the pool.
            if let requestedIP, bindings[mac]?.ip == requestedIP, declined.count < Self.maximumBindings {
                unbind(mac)
                declined[requestedIP] = Date().addingTimeInterval(Self.declineSeconds)
            }
            return []
        default:
            return []
        }
    }

    func activeLeases() -> [DHCPLease] {
        let now = Date()
        return bindings
            .filter { !$0.value.isOffer && $0.value.expiresAt > now }
            .map { DHCPLease(mac: $0.key, ip: $0.value.ip, hostname: $0.value.hostname, expiresAt: $0.value.expiresAt) }
            .sorted { $0.ip < $1.ip }
    }

    /// Carries the bindings of a replaced server over, as far as they fit the new configuration.
    func adoptBindings(from other: IsolatedNetworkDHCPv4Server) {
        let now = Date()
        for (mac, binding) in other.bindings
        where binding.expiresAt > now && isInRange(binding.ip) && binding.ip != serverIP {
            bindings[mac] = binding
            macByIP[binding.ip] = mac
        }
        declined = other.declined
    }

    private func selectRequestIP(mac: String, request: DHCPv4Packet, requested: UInt32?) -> UInt32? {
        if let requested { return requested }
        if request.ciaddr != 0 { return request.ciaddr }
        return bindings[mac]?.ip
    }

    private func allocateIP(for mac: String, requested: UInt32?) -> UInt32? {
        cleanupExpired()
        if let existing = bindings[mac] {
            return existing.ip
        }
        var candidate: UInt32?
        if let requested, isInRange(requested), canAssign(ip: requested, to: mac) {
            candidate = requested
        } else {
            candidate = (rangeStart...rangeEnd).first { canAssign(ip: $0, to: mac) }
        }
        guard let ip = candidate,
              bind(mac, to: ip, hostname: nil, seconds: Self.offerSeconds, isOffer: true) else { return nil }
        return ip
    }

    private func canAssign(ip: UInt32, to mac: String) -> Bool {
        if ip == serverIP { return false }
        if declined[ip] != nil { return false }
        guard let holder = macByIP[ip] else { return true }
        return holder == mac
    }

    private func bind(_ mac: String, to ip: UInt32, hostname: String?, seconds: TimeInterval, isOffer: Bool) -> Bool {
        if bindings[mac] == nil && bindings.count >= Self.maximumBindings { return false }
        if let previous = bindings[mac], previous.ip != ip {
            macByIP[previous.ip] = nil
        }
        bindings[mac] = Binding(ip: ip, hostname: hostname, expiresAt: Date().addingTimeInterval(seconds), isOffer: isOffer)
        macByIP[ip] = mac
        return true
    }

    private func unbind(_ mac: String) {
        guard let binding = bindings.removeValue(forKey: mac) else { return }
        macByIP[binding.ip] = nil
    }

    private func isInRange(_ ip: UInt32) -> Bool { ip >= rangeStart && ip <= rangeEnd }

    private func cleanupExpired() {
        let now = Date()
        for (mac, binding) in bindings where binding.expiresAt <= now {
            unbind(mac)
        }
        declined = declined.filter { $0.value > now }
    }

    private func makeReply(request: DHCPv4Packet, type: UInt8, yourIP: UInt32) -> Data {
        var options: [UInt8] = []
        func appendOption(_ code: UInt8, _ bytes: [UInt8]) {
            options.append(code)
            options.append(UInt8(bytes.count))
            options.append(contentsOf: bytes)
        }
        appendOption(53, [type]) // DHCP message type
        appendOption(54, Self.ipBytes(serverIP)) // server identifier
        if type == 5 || type == 2 {
            appendOption(51, Self.u32Bytes(leaseSeconds)) // lease time (not allowed in a NAK)
            appendOption(1, Self.ipBytes(subnetMask))
            if let gateway {
                appendOption(3, Self.ipBytes(gateway))
            }
            if !dnsServers.isEmpty {
                // An option carries at most 255 bytes.
                appendOption(6, dnsServers.prefix(63).flatMap(Self.ipBytes))
            }
            appendOption(58, Self.u32Bytes(max(30, leaseSeconds / 2)))
            appendOption(59, Self.u32Bytes(max(45, leaseSeconds - leaseSeconds / 8)))
        }
        if type == 6 {
            appendOption(56, Array("Invalid DHCP request".utf8))
        }
        options.append(255)

        return DHCPv4Packet.buildReply(
            request: request,
            serverMAC: serverMAC,
            serverIP: serverIP,
            yourIP: yourIP,
            broadcast: type == 6 || (request.flags & 0x8000) != 0 || request.ciaddr == 0,
            options: options
        )
    }

    static func parseIPv4(_ string: String) -> UInt32? {
        let parts = string.split(separator: ".")
        guard parts.count == 4 else { return nil }
        var value: UInt32 = 0
        for part in parts {
            guard let b = UInt8(part) else { return nil }
            value = (value << 8) | UInt32(b)
        }
        return value
    }

    private static func parseIPv4Bytes(_ bytes: [UInt8]) -> UInt32? {
        guard bytes.count == 4 else { return nil }
        return (UInt32(bytes[0]) << 24) | (UInt32(bytes[1]) << 16) | (UInt32(bytes[2]) << 8) | UInt32(bytes[3])
    }

    private static func ipBytes(_ ip: UInt32) -> [UInt8] {
        [UInt8((ip >> 24) & 0xff), UInt8((ip >> 16) & 0xff), UInt8((ip >> 8) & 0xff), UInt8(ip & 0xff)]
    }

    private static func u32Bytes(_ v: UInt32) -> [UInt8] {
        [UInt8((v >> 24) & 0xff), UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)]
    }

    private static func macString(_ bytes: [UInt8]) -> String {
        bytes.prefix(6).map { String(format: "%02x", $0) }.joined(separator: ":")
    }
}

nonisolated private struct DHCPv4Packet: Sendable {
    let xid: [UInt8]
    let flags: UInt16
    let ciaddr: UInt32
    let chaddr: [UInt8]
    let giaddr: UInt32
    let options: [UInt8: [UInt8]]
    let srcMAC: [UInt8]

    func option(_ code: UInt8) -> [UInt8]? { options[code] }

    func hostname() -> String? {
        guard let bytes = option(12) else { return nil }
        return String(bytes: bytes, encoding: .utf8)
    }

    /// Parses a client message. All lengths are guest controlled and must be checked before use.
    static func parseEthernet(frame: Data) -> DHCPv4Packet? {
        // Cheap checks before copying: IPv4 ethertype, UDP protocol, DHCP server port.
        let start = frame.startIndex
        guard frame.count >= 42,
              frame[start + 12] == 0x08, frame[start + 13] == 0x00,
              frame[start + 23] == 17 else { return nil }
        let portOffset = 14 + Int(frame[start + 14] & 0x0f) * 4 + 2
        guard frame.count >= portOffset + 2,
              frame[start + portOffset] == 0, frame[start + portOffset + 1] == 67 else { return nil }
        let bytes = [UInt8](frame)
        let srcMAC = Array(bytes[6..<12])
        // IPv4
        let ipOffset = 14
        let verIhl = bytes[ipOffset]
        guard (verIhl >> 4) == 4 else { return nil }
        let ihl = Int(verIhl & 0x0f) * 4
        let totalLength = Int(UInt16(bytes[ipOffset + 2]) << 8 | UInt16(bytes[ipOffset + 3]))
        guard ihl >= 20, totalLength >= ihl + 8, ipOffset + totalLength <= bytes.count else { return nil }
        // Fragments (MF set or non-zero offset) cannot be reassembled here.
        guard (UInt16(bytes[ipOffset + 6]) << 8 | UInt16(bytes[ipOffset + 7])) & 0x3fff == 0 else { return nil }
        let udpOffset = ipOffset + ihl
        let srcPort = UInt16(bytes[udpOffset]) << 8 | UInt16(bytes[udpOffset + 1])
        let dstPort = UInt16(bytes[udpOffset + 2]) << 8 | UInt16(bytes[udpOffset + 3])
        guard srcPort == 68 && dstPort == 67 else { return nil }
        let udpLen = Int(UInt16(bytes[udpOffset + 4]) << 8 | UInt16(bytes[udpOffset + 5]))
        guard udpLen >= 8 + 240, udpOffset + udpLen <= ipOffset + totalLength else { return nil }
        let bootp = Array(bytes[(udpOffset + 8)..<(udpOffset + udpLen)])
        guard bootp[0] == 1 else { return nil } // BOOTREQUEST
        let xid = Array(bootp[4..<8])
        let flags = UInt16(bootp[10]) << 8 | UInt16(bootp[11])
        let ciaddr = Self.readU32(bootp, 12)
        let giaddr = Self.readU32(bootp, 24)
        let chaddr = Array(bootp[28..<44])
        // options
        var options: [UInt8: [UInt8]] = [:]
        let magic: [UInt8] = [99, 130, 83, 99]
        if Array(bootp[236..<240]) == magic {
            var i = 240
            while i < bootp.count {
                let code = bootp[i]
                i += 1
                if code == 255 { break }
                if code == 0 { continue }
                if i >= bootp.count { break }
                let len = Int(bootp[i]); i += 1
                if i + len > bootp.count { break }
                options[code] = Array(bootp[i..<(i + len)])
                i += len
            }
        }
        return DHCPv4Packet(xid: xid, flags: flags, ciaddr: ciaddr, chaddr: chaddr, giaddr: giaddr, options: options, srcMAC: srcMAC)
    }

    static func buildReply(request: DHCPv4Packet, serverMAC: [UInt8], serverIP: UInt32, yourIP: UInt32, broadcast: Bool, options: [UInt8]) -> Data {
        // BOOTP payload
        var bootp = [UInt8](repeating: 0, count: 236)
        bootp[0] = 2 // BOOTREPLY
        bootp[1] = 1 // ethernet
        bootp[2] = 6 // hlen
        bootp[4] = request.xid[0]; bootp[5] = request.xid[1]; bootp[6] = request.xid[2]; bootp[7] = request.xid[3]
        bootp[10] = UInt8((request.flags >> 8) & 0xff); bootp[11] = UInt8(request.flags & 0xff)
        // yiaddr
        writeU32(&bootp, 16, yourIP)
        // siaddr (server IP)
        writeU32(&bootp, 20, serverIP)
        // giaddr
        writeU32(&bootp, 24, request.giaddr)
        // chaddr
        for i in 0..<min(16, request.chaddr.count) { bootp[28 + i] = request.chaddr[i] }
        // magic cookie
        bootp.append(contentsOf: [99, 130, 83, 99])
        bootp.append(contentsOf: options)
        // pad minimum BOOTP size
        if bootp.count < 300 { bootp.append(contentsOf: [UInt8](repeating: 0, count: 300 - bootp.count)) }

        // UDP
        let srcPort: UInt16 = 67
        let dstPort: UInt16 = 68
        let udpLen = UInt16(8 + bootp.count)
        var udp = [UInt8]()
        udp.append(contentsOf: u16(srcPort))
        udp.append(contentsOf: u16(dstPort))
        udp.append(contentsOf: u16(udpLen))
        udp.append(contentsOf: [0, 0]) // checksum (0 = ok for IPv4/UDP)
        udp.append(contentsOf: bootp)

        // IPv4
        let totalLen = UInt16(20 + udp.count)
        var ip = [UInt8](repeating: 0, count: 20)
        ip[0] = 0x45
        ip[2] = UInt8((totalLen >> 8) & 0xff); ip[3] = UInt8(totalLen & 0xff)
        ip[8] = 64 // TTL
        ip[9] = 17 // UDP
        // src IP
        let srcIPBytes = ipBytes(serverIP)
        ip[12] = srcIPBytes[0]; ip[13] = srcIPBytes[1]; ip[14] = srcIPBytes[2]; ip[15] = srcIPBytes[3]
        // dst IP: broadcast for NAKs and clients without an address, else unicast
        let dstIP: UInt32 = broadcast ? 0xFFFFFFFF : yourIP
        let dstIPBytes = ipBytes(dstIP)
        ip[16] = dstIPBytes[0]; ip[17] = dstIPBytes[1]; ip[18] = dstIPBytes[2]; ip[19] = dstIPBytes[3]
        let csum = ipv4Checksum(ip)
        ip[10] = UInt8((csum >> 8) & 0xff); ip[11] = UInt8(csum & 0xff)

        // Ethernet
        let dstMAC: [UInt8] = broadcast ? [0xff,0xff,0xff,0xff,0xff,0xff] : Array(request.srcMAC.prefix(6))
        var frame = [UInt8]()
        frame.append(contentsOf: dstMAC)
        frame.append(contentsOf: serverMAC.prefix(6))
        frame.append(contentsOf: [0x08, 0x00])
        frame.append(contentsOf: ip)
        frame.append(contentsOf: udp)
        return Data(frame)
    }

    private static func readU32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        (UInt32(bytes[offset]) << 24) | (UInt32(bytes[offset + 1]) << 16) | (UInt32(bytes[offset + 2]) << 8) | UInt32(bytes[offset + 3])
    }
    private static func writeU32(_ bytes: inout [UInt8], _ offset: Int, _ value: UInt32) {
        bytes[offset] = UInt8((value >> 24) & 0xff)
        bytes[offset + 1] = UInt8((value >> 16) & 0xff)
        bytes[offset + 2] = UInt8((value >> 8) & 0xff)
        bytes[offset + 3] = UInt8(value & 0xff)
    }
    private static func ipBytes(_ ip: UInt32) -> [UInt8] {
        [UInt8((ip >> 24) & 0xff), UInt8((ip >> 16) & 0xff), UInt8((ip >> 8) & 0xff), UInt8(ip & 0xff)]
    }
    private static func u16(_ v: UInt16) -> [UInt8] { [UInt8((v >> 8) & 0xff), UInt8(v & 0xff)] }
    private static func ipv4Checksum(_ header: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        var i = 0
        while i + 1 < header.count {
            if i == 10 { i += 2; continue } // checksum field
            sum += UInt32(header[i]) << 8 | UInt32(header[i + 1])
            i += 2
        }
        while (sum >> 16) != 0 { sum = (sum & 0xffff) + (sum >> 16) }
        return ~UInt16(sum & 0xffff)
    }
}
