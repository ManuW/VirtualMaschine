import Foundation

/// Decides which configuration `vmnetctl install-daemon` installs.
public enum InstallConfig {
    public struct Result: Sendable {
        public var config: NetworkConfig
        /// False if the existing file is kept untouched.
        public var write: Bool
        public var warnings: [String]
    }

    /// `options` are `vmnetd` command line options given by the user, except `--name` and `--config`.
    public static func resolve(name: String, options: [String], configPath: String, force: Bool) throws -> Result {
        if !force && FileManager.default.fileExists(atPath: configPath) {
            let existing: NetworkConfig
            do {
                existing = try NetworkConfig.load(from: URL(fileURLWithPath: configPath))
            } catch {
                throw ConfigError("cannot read existing config \(configPath) (use --force to overwrite): \(error)")
            }
            guard existing.name == name else {
                throw ConfigError("existing config \(configPath) is for network '\(existing.name)', not '\(name)' (use --force to overwrite)")
            }
            var warnings = try existing.validate()
            if !options.isEmpty {
                let requested = try? DaemonArguments.parse(["--config", configPath] + options).config
                if requested != existing {
                    warnings.append("keeping existing config \(configPath); ignoring differing options (use --force to overwrite it)")
                }
            }
            return Result(config: existing, write: false, warnings: warnings)
        }

        let parsed = try DaemonArguments.parse(["--name", name] + options)
        var config = parsed.config
        let givesSubnet = options.contains { $0 == "--subnet" || $0.hasPrefix("--subnet=") }
        if !givesSubnet, let network = NetworkConfig.networkAddress(of: config.gateway, mask: config.mask) {
            config.subnet = network
        }
        guard config.stateDir.hasPrefix("/") else {
            throw ConfigError("--state-dir must be an absolute path")
        }
        return Result(config: config, write: true, warnings: try config.validate())
    }
}
