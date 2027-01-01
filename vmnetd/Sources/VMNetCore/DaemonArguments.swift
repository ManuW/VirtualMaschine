import Foundation

public struct ArgumentError: Error, Equatable, CustomStringConvertible {
    public var description: String

    public init(_ description: String) {
        self.description = description
    }
}

/// Command line of `vmnetd`. Options may be written as `--opt value` or `--opt=value`.
public struct DaemonArguments: Sendable {
    public var config: NetworkConfig
    public var configPath: String?
    public var warnings: [String]
    public var showHelp: Bool

    public static let usage = """
    Usage: vmnetd [options]

    Options (--opt <value> or --opt=<value>):
      --mode <host-only|shared|bridged>   Network mode (default: host-only)
      --name <name>                       Network instance name (default: hostonly)
      --subnet <ipv4>                     Subnet address (default: 192.168.168.0)
      --mask <ipv4>                       Subnet mask (default: 255.255.255.0)
      --gateway <ipv4>                    Host/gateway address; the vmnet DHCP pool starts after it (default: 192.168.168.1)
      --dhcp-end <ipv4>                   DHCP end address (default: 192.168.168.254)
      --dhcp <vmnet|off>                  DHCP mode (default: vmnet). off: host-only mode only
      --interface <name>                  Bridge interface (required for bridged mode)
      --socket-group <group>              Unix socket group (default: staff)
      --state-dir <path>                  State/socket directory (default: /var/run/vmnetd)
      --config <path>                     Load JSON config file (CLI options override)
      -h, --help                          Show help
    """

    private static let valueOptions: Set<String> = [
        "--mode", "--name", "--subnet", "--mask", "--gateway", "--dhcp-end", "--dhcp",
        "--interface", "--socket-group", "--state-dir", "--config",
    ]

    /// Parses the arguments following the program name.
    public static func parse(_ args: [String]) throws -> DaemonArguments {
        var options: [(name: String, value: String)] = []
        var help = false
        var index = 0
        while index < args.count {
            var name = args[index]
            var value: String?
            index += 1
            if name.hasPrefix("--"), let equals = name.firstIndex(of: "=") {
                value = String(name[name.index(after: equals)...])
                name = String(name[..<equals])
            }
            if value == nil, name == "-h" || name == "--help" {
                help = true
                break
            }
            guard valueOptions.contains(name) else {
                throw ArgumentError("unknown argument: \(args[index - 1])\n\n\(usage)")
            }
            if value == nil, index < args.count {
                value = args[index]
                index += 1
            }
            guard let value, !value.isEmpty else { throw ArgumentError("missing value for \(name)") }
            options.append((name, value))
        }
        if help {
            return DaemonArguments(config: NetworkConfig(), configPath: nil, warnings: [], showHelp: true)
        }

        // The config file is loaded first so that all other options override it.
        let configPath = options.first { $0.name == "--config" }?.value
        var config = try configPath.map { try NetworkConfig.load(from: URL(fileURLWithPath: $0)) } ?? NetworkConfig()

        for (name, value) in options {
            switch name {
            case "--mode":
                guard let mode = VMNetMode(rawValue: value) else { throw ArgumentError("invalid --mode: \(value)") }
                config.mode = mode
            case "--name": config.name = value
            case "--subnet": config.subnet = value
            case "--mask": config.mask = value
            case "--gateway": config.gateway = value
            case "--dhcp-end": config.dhcpEnd = value
            case "--dhcp":
                guard let mode = DHCPMode(cliValue: value) else {
                    throw ArgumentError("invalid --dhcp value: \(value) (supported: vmnet, off)")
                }
                config.dhcpMode = mode
            case "--interface": config.bridgeInterface = value
            case "--socket-group": config.socketGroup = value
            case "--state-dir": config.stateDir = value
            default: break // --config
            }
        }

        return DaemonArguments(config: config, configPath: configPath, warnings: try config.validate(), showHelp: false)
    }
}
