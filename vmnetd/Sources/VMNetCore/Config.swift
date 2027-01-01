import Foundation
import Darwin

public struct ConfigError: Error, Equatable, CustomStringConvertible {
    public var description: String

    public init(_ description: String) {
        self.description = description
    }
}

public enum VMNetMode: String, Codable, CaseIterable, Sendable {
    case hostOnly = "host-only"
    case shared = "shared"
    case bridged = "bridged"
}

public enum DHCPMode: String, Codable, CaseIterable, Sendable {
    case vmnet
    /// No DHCP from vmnet (host-only), so that a guest can serve DHCPv4/DHCPv6.
    case off

    public init?(cliValue: String) {
        switch cliValue.lowercased() {
        case "on", "true", "1", "yes", "vmnet", "builtin", "built-in":
            self = .vmnet
        case "off", "false", "0", "no":
            self = .off
        default:
            return nil
        }
    }

    public var usesVMNetBuiltInDHCP: Bool {
        self == .vmnet
    }
}

public struct NetworkConfig: Codable, Sendable, Equatable {
    public var name: String
    public var mode: VMNetMode
    public var bridgeInterface: String?
    public var subnet: String
    public var mask: String
    public var gateway: String
    public var dhcpStart: String?
    public var dhcpEnd: String
    public var dhcpMode: DHCPMode
    public var socketGroup: String?
    public var stateDir: String

    public init(
        name: String = "hostonly",
        mode: VMNetMode = .hostOnly,
        bridgeInterface: String? = nil,
        subnet: String = "192.168.168.0",
        mask: String = "255.255.255.0",
        gateway: String = "192.168.168.1",
        dhcpStart: String? = nil,
        dhcpEnd: String = "192.168.168.254",
        dhcpMode: DHCPMode = .vmnet,
        socketGroup: String? = "staff",
        stateDir: String = "/var/run/vmnetd"
    ) {
        self.name = name
        self.mode = mode
        self.bridgeInterface = bridgeInterface
        self.subnet = subnet
        self.mask = mask
        self.gateway = gateway
        self.dhcpStart = dhcpStart
        self.dhcpEnd = dhcpEnd
        self.dhcpMode = dhcpMode
        self.socketGroup = socketGroup
        self.stateDir = stateDir
    }

    private enum CodingKeys: String, CodingKey {
        case name, mode, bridgeInterface, subnet, mask, gateway, dhcpStart, dhcpEnd
        case dhcpMode, dhcpEnabled // legacy
        case socketGroup, stateDir
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? "hostonly"
        mode = try c.decodeIfPresent(VMNetMode.self, forKey: .mode) ?? .hostOnly
        bridgeInterface = try c.decodeIfPresent(String.self, forKey: .bridgeInterface)
        subnet = try c.decodeIfPresent(String.self, forKey: .subnet) ?? "192.168.168.0"
        mask = try c.decodeIfPresent(String.self, forKey: .mask) ?? "255.255.255.0"
        gateway = try c.decodeIfPresent(String.self, forKey: .gateway) ?? "192.168.168.1"
        dhcpStart = try c.decodeIfPresent(String.self, forKey: .dhcpStart)
        dhcpEnd = try c.decodeIfPresent(String.self, forKey: .dhcpEnd) ?? "192.168.168.254"
        if let raw = try c.decodeIfPresent(String.self, forKey: .dhcpMode) {
            guard let m = DHCPMode(cliValue: raw) else {
                throw DecodingError.dataCorruptedError(forKey: .dhcpMode, in: c, debugDescription: "dhcpMode '\(raw)' is not supported. Supported: vmnet, off")
            }
            dhcpMode = m
        } else if let enabled = try c.decodeIfPresent(Bool.self, forKey: .dhcpEnabled) {
            dhcpMode = enabled ? .vmnet : .off
        } else {
            dhcpMode = .vmnet
        }
        socketGroup = try c.decodeIfPresent(String.self, forKey: .socketGroup) ?? "staff"
        stateDir = try c.decodeIfPresent(String.self, forKey: .stateDir) ?? "/var/run/vmnetd"
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(name, forKey: .name)
        try c.encode(mode, forKey: .mode)
        try c.encodeIfPresent(bridgeInterface, forKey: .bridgeInterface)
        try c.encode(subnet, forKey: .subnet)
        try c.encode(mask, forKey: .mask)
        try c.encode(gateway, forKey: .gateway)
        try c.encodeIfPresent(dhcpStart, forKey: .dhcpStart)
        try c.encode(dhcpEnd, forKey: .dhcpEnd)
        try c.encode(dhcpMode, forKey: .dhcpMode)
        try c.encode(dhcpEnabled, forKey: .dhcpEnabled) // legacy compatibility
        try c.encodeIfPresent(socketGroup, forKey: .socketGroup)
        try c.encode(stateDir, forKey: .stateDir)
    }

    public var dhcpEnabled: Bool {
        get { dhcpMode == .vmnet }
        set { dhcpMode = newValue ? .vmnet : .off }
    }

    public var dataSocketPath: String { "\(stateDir)/\(name).sock" }
    public var controlSocketPath: String { "\(stateDir)/\(name).ctl.sock" }
    public var lockFilePath: String { "\(stateDir)/\(name).lock" }

    public static func networkAddress(of address: String, mask: String) -> String? {
        var addr = in_addr(), netmask = in_addr()
        guard inet_pton(AF_INET, address, &addr) == 1, inet_pton(AF_INET, mask, &netmask) == 1 else { return nil }
        addr.s_addr &= netmask.s_addr
        var text = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &addr, &text, socklen_t(text.count)) != nil else { return nil }
        return String(decoding: text.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    /// Throws for settings the daemon cannot run with and returns warnings for ignored or
    /// inconsistent ones.
    public func validate() throws -> [String] {
        if name.isEmpty || name.contains("/") || name.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) {
            throw ConfigError("invalid name: must be non-empty without '/' or control characters")
        }
        if dhcpMode == .off && mode != .hostOnly {
            throw ConfigError("dhcpMode off is only supported in host-only mode")
        }
        if mode == .bridged {
            if bridgeInterface?.isEmpty ?? true {
                throw ConfigError("bridgeInterface (--interface) is required for bridged mode")
            }
            return [] // the LAN provides addressing; subnet settings are unused
        }

        func ipv4(_ value: String, _ field: String) throws -> UInt32 {
            var addr = in_addr()
            guard inet_pton(AF_INET, value, &addr) == 1 else {
                throw ConfigError("\(field) is not an IPv4 address: \(value)")
            }
            return UInt32(bigEndian: addr.s_addr)
        }
        let gatewayAddress = try ipv4(gateway, "gateway")
        let netmask = try ipv4(mask, "mask")
        guard netmask != 0, (~netmask & (~netmask &+ 1)) == 0 else {
            throw ConfigError("mask is not a valid netmask: \(mask)")
        }
        if dhcpMode == .vmnet {
            let endAddress = try ipv4(dhcpEnd, "dhcpEnd")
            guard gatewayAddress & netmask == endAddress & netmask, endAddress > gatewayAddress else {
                let hint = dhcpStart.map { "; dhcpStart \($0) is ignored, set gateway to the host address instead" } ?? ""
                throw ConfigError("dhcpEnd \(dhcpEnd) must be above gateway \(gateway) in the same network (mask \(mask))\(hint)")
            }
        }

        var warnings: [String] = []
        if (try? ipv4(subnet, "subnet")) != gatewayAddress & netmask {
            warnings.append("subnet \(subnet) does not match gateway \(gateway) / mask \(mask); vmnet uses the gateway and mask")
        }
        if dhcpMode == .vmnet, let dhcpStart, dhcpStart != gateway {
            warnings.append("dhcpStart is ignored: vmnet always starts the DHCP pool right after the gateway (\(gateway))")
        }
        return warnings
    }

    public static func load(from url: URL) throws -> NetworkConfig {
        let data = try Data(contentsOf: url)
        return try JSONDecoder().decode(NetworkConfig.self, from: data)
    }

    public func save(to url: URL) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(self)
        let dir = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let tmp = url.appendingPathExtension("tmp")
        try data.write(to: tmp, options: .atomic)
        if FileManager.default.fileExists(atPath: url.path) {
            _ = try FileManager.default.replaceItemAt(url, withItemAt: tmp)
        } else {
            try FileManager.default.moveItem(at: tmp, to: url)
        }
    }
}
