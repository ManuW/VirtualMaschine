//
//  IsolatedNetwork.swift
//  VirtualMaschine
//

import Foundation

/// Persistent definition of an app-managed isolated virtual L2 network.
///
/// The network has no host attachment, no vmnet, no NAT and no forwarding.
/// It exists only as an in-app switch connecting VM network interfaces.
nonisolated struct IsolatedNetworkConfiguration: Codable, Identifiable, Hashable, Sendable {
    var id: UUID = UUID()
    var name: String
    var dhcpV4Enabled: Bool = true
    var dhcpV4Subnet: String = "192.168.56.0"
    var dhcpV4Mask: String = "255.255.255.0"
    var dhcpV4RangeStart: String = "192.168.56.100"
    var dhcpV4RangeEnd: String = "192.168.56.200"
    /// Optional gateway to announce via DHCP. Empty/nil means no gateway (isolated default).
    var dhcpV4Gateway: String?
    /// Optional DNS servers to announce via DHCP. Empty means none.
    var dhcpV4DNSServers: [String] = []
    var dhcpV4LeaseSeconds: Int = 3600

    // DHCPv6 and router advertisements
    var dhcpV6Enabled: Bool = false
    var dhcpV6Prefix: String = "fd66:766d:6e65:7431::"
    var dhcpV6PrefixLength: Int = 64
    var raEnabled: Bool = false

    init(
        id: UUID = UUID(),
        name: String,
        dhcpV4Enabled: Bool = true,
        dhcpV4Subnet: String = "192.168.56.0",
        dhcpV4Mask: String = "255.255.255.0",
        dhcpV4RangeStart: String = "192.168.56.100",
        dhcpV4RangeEnd: String = "192.168.56.200",
        dhcpV4Gateway: String? = nil,
        dhcpV4DNSServers: [String] = [],
        dhcpV4LeaseSeconds: Int = 3600,
        dhcpV6Enabled: Bool = false,
        dhcpV6Prefix: String = "fd66:766d:6e65:7431::",
        dhcpV6PrefixLength: Int = 64,
        raEnabled: Bool = false
    ) {
        self.id = id
        self.name = name
        self.dhcpV4Enabled = dhcpV4Enabled
        self.dhcpV4Subnet = dhcpV4Subnet
        self.dhcpV4Mask = dhcpV4Mask
        self.dhcpV4RangeStart = dhcpV4RangeStart
        self.dhcpV4RangeEnd = dhcpV4RangeEnd
        self.dhcpV4Gateway = dhcpV4Gateway
        self.dhcpV4DNSServers = dhcpV4DNSServers
        self.dhcpV4LeaseSeconds = dhcpV4LeaseSeconds
        self.dhcpV6Enabled = dhcpV6Enabled
        self.dhcpV6Prefix = dhcpV6Prefix
        self.dhcpV6PrefixLength = dhcpV6PrefixLength
        self.raEnabled = raEnabled
    }

    static func defaultPentestLab(name: String = "pentest-lab") -> IsolatedNetworkConfiguration {
        IsolatedNetworkConfiguration(name: name)
    }

    private enum CodingKeys: String, CodingKey {
        case id, name, dhcpV4Enabled, dhcpV4Subnet, dhcpV4Mask, dhcpV4RangeStart, dhcpV4RangeEnd
        case dhcpV4Gateway, dhcpV4DNSServers, dhcpV4LeaseSeconds
        case dhcpV6Enabled, dhcpV6Prefix, dhcpV6PrefixLength, raEnabled
    }

    /// Fields added later must stay optional here so that older files keep loading.
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            id: try container.decode(UUID.self, forKey: .id),
            name: try container.decode(String.self, forKey: .name)
        )
        func read<T: Decodable>(_ key: CodingKeys, into value: inout T) throws {
            if let decoded = try container.decodeIfPresent(T.self, forKey: key) { value = decoded }
        }
        try read(.dhcpV4Enabled, into: &dhcpV4Enabled)
        try read(.dhcpV4Subnet, into: &dhcpV4Subnet)
        try read(.dhcpV4Mask, into: &dhcpV4Mask)
        try read(.dhcpV4RangeStart, into: &dhcpV4RangeStart)
        try read(.dhcpV4RangeEnd, into: &dhcpV4RangeEnd)
        dhcpV4Gateway = try container.decodeIfPresent(String.self, forKey: .dhcpV4Gateway)
        try read(.dhcpV4DNSServers, into: &dhcpV4DNSServers)
        try read(.dhcpV4LeaseSeconds, into: &dhcpV4LeaseSeconds)
        try read(.dhcpV6Enabled, into: &dhcpV6Enabled)
        try read(.dhcpV6Prefix, into: &dhcpV6Prefix)
        try read(.dhcpV6PrefixLength, into: &dhcpV6PrefixLength)
        try read(.raEnabled, into: &raEnabled)
    }

    /// Locally administered MAC for the network's own services, derived from the network ID.
    /// `offset` (0 or 6) selects different ID bytes for different services.
    func serverMAC(offset: Int) -> [UInt8] {
        let bytes = withUnsafeBytes(of: id.uuid) { Array($0) }
        var mac = Array(bytes[offset..<(offset + 6)])
        mac[0] = (mac[0] | 0x02) & 0xFE
        return mac
    }

    func hasSameDHCPv4Settings(as other: IsolatedNetworkConfiguration) -> Bool {
        dhcpV4Enabled == other.dhcpV4Enabled
            && dhcpV4Subnet == other.dhcpV4Subnet
            && dhcpV4Mask == other.dhcpV4Mask
            && dhcpV4RangeStart == other.dhcpV4RangeStart
            && dhcpV4RangeEnd == other.dhcpV4RangeEnd
            && dhcpV4Gateway == other.dhcpV4Gateway
            && dhcpV4DNSServers == other.dhcpV4DNSServers
            && dhcpV4LeaseSeconds == other.dhcpV4LeaseSeconds
    }

    func hasSameDHCPv6Settings(as other: IsolatedNetworkConfiguration) -> Bool {
        dhcpV6Enabled == other.dhcpV6Enabled
            && dhcpV6Prefix == other.dhcpV6Prefix
            && dhcpV6PrefixLength == other.dhcpV6PrefixLength
            && raEnabled == other.raEnabled
    }
}
