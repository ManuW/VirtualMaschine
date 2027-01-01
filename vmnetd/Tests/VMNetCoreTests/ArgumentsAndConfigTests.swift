import Testing
import Foundation
@testable import VMNetCore

private func temporaryDirectory() throws -> URL {
    // Tests stay inside the package (in the build directory).
    let url = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent(".build/test-tmp/\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    return url
}

private let packageRoot = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()

struct DaemonArgumentsTests {
    @Test func acceptsBothOptionSyntaxes() throws {
        let separate = try DaemonArguments.parse(["--mode", "shared", "--name", "n1", "--gateway", "10.0.0.1", "--mask", "255.255.255.0", "--dhcp-end", "10.0.0.200", "--subnet", "10.0.0.0"])
        let joined = try DaemonArguments.parse(["--mode=shared", "--name=n1", "--gateway=10.0.0.1", "--mask=255.255.255.0", "--dhcp-end=10.0.0.200", "--subnet=10.0.0.0"])
        #expect(separate.config == joined.config)
        #expect(joined.config.mode == .shared)
        #expect(joined.config.name == "n1")
        #expect(joined.config.gateway == "10.0.0.1")
        #expect(joined.warnings.isEmpty)
    }

    @Test(arguments: [true, false])
    func loadsConfigFileAndLetsOptionsOverride(joined: Bool) throws {
        let dir = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let path = dir.appendingPathComponent("config.json")
        try NetworkConfig(name: "fromfile", mode: .shared).save(to: path)

        let option = joined ? ["--config=\(path.path)"] : ["--config", path.path]
        let parsed = try DaemonArguments.parse(["--name", "override"] + option)
        #expect(parsed.configPath == path.path)
        #expect(parsed.config.mode == .shared)
        #expect(parsed.config.name == "override")
    }

    @Test(arguments: [
        ["--nope"], ["--nope=1"], ["positional"], ["--name"], ["--name="], ["--mode=foo"],
        ["--dhcp", "custom"], ["--mode", "shared", "--dhcp", "off"],
        ["--mode", "bridged", "--interface", "en0", "--dhcp", "off"], ["--mode", "bridged"], ["--gateway", "abc"], ["--dhcp-end", "10.0.0.5"],
        ["--name", "a/b"],
    ])
    func rejectsInvalidArguments(args: [String]) {
        #expect(throws: (any Error).self) { _ = try DaemonArguments.parse(args) }
    }

    @Test func dhcpOffNeedsNoDHCPRange() throws {
        // The default dhcpEnd is in another network and must not matter.
        let parsed = try DaemonArguments.parse(["--dhcp", "off", "--gateway", "10.0.0.1"])
        #expect(parsed.config.dhcpMode == .off)
        #expect(!parsed.warnings.contains { $0.contains("dhcp") })

        let data = try JSONEncoder().encode(parsed.config)
        #expect(try JSONDecoder().decode(NetworkConfig.self, from: data) == parsed.config)
        let legacy = try JSONDecoder().decode(NetworkConfig.self, from: Data(#"{"dhcpEnabled":false}"#.utf8))
        #expect(legacy.dhcpMode == .off)
    }

    @Test func help() throws {
        #expect(try DaemonArguments.parse(["--help"]).showHelp)
        #expect(try DaemonArguments.parse(["-h"]).showHelp)
    }

    @Test func dhcpStartIsIgnoredWithWarning() throws {
        let config = NetworkConfig(dhcpStart: "192.168.168.100")
        let warnings = try config.validate()
        #expect(warnings.count == 1)
        #expect(warnings.first?.contains("dhcpStart") == true)
    }

    /// The plist template and the generated job must be accepted by the parser.
    @Test func launchDaemonArgumentsParse() throws {
        let generated = try LaunchDaemonPlist.data(label: "l", prefix: "/opt/vmnetd", configPath: "/x/config.json")
        let job = try #require(try PropertyListSerialization.propertyList(from: generated, format: nil) as? [String: Any])
        #expect(job["ProgramArguments"] as? [String] == ["/opt/vmnetd/bin/vmnetd", "--config", "/x/config.json"])
        #expect((job["KeepAlive"] as? [String: Bool]) == ["SuccessfulExit": false])

        let template = try Data(contentsOf: packageRoot.appendingPathComponent("deploy/dev.ai.mawe.vmnetd.hostonly.plist"))
        let templateJob = try #require(try PropertyListSerialization.propertyList(from: template, format: nil) as? [String: Any])
        let arguments = try #require(templateJob["ProgramArguments"] as? [String])
        let parsed = try DaemonArguments.parse(Array(arguments.dropFirst()))
        #expect(parsed.config == NetworkConfig())
        #expect(parsed.warnings.isEmpty)
    }
}

struct InstallConfigTests {
    @Test func keepsExistingConfigUnlessForced() throws {
        let dir = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let path = dir.appendingPathComponent("config.json")
        let existing = NetworkConfig(mode: .shared, socketGroup: "_vmnetd")
        try existing.save(to: path)

        let kept = try InstallConfig.resolve(name: "hostonly", options: [], configPath: path.path, force: false)
        #expect(!kept.write)
        #expect(kept.config == existing)
        #expect(kept.warnings.isEmpty)

        let ignored = try InstallConfig.resolve(name: "hostonly", options: ["--mode", "host-only"], configPath: path.path, force: false)
        #expect(!ignored.write)
        #expect(ignored.config == existing)
        #expect(ignored.warnings.count == 1)

        let forced = try InstallConfig.resolve(name: "hostonly", options: ["--state-dir", "/var/run/other"], configPath: path.path, force: true)
        #expect(forced.write)
        #expect(forced.config.mode == .hostOnly)
        #expect(forced.config.stateDir == "/var/run/other")

        #expect(throws: ConfigError.self) {
            _ = try InstallConfig.resolve(name: "other", options: [], configPath: path.path, force: false)
        }
    }

    @Test func derivesSubnetFromGateway() throws {
        let result = try InstallConfig.resolve(
            name: "n", options: ["--gateway", "10.1.2.1", "--dhcp-end", "10.1.2.99"],
            configPath: "/nonexistent/config.json", force: false
        )
        #expect(result.write)
        #expect(result.config.subnet == "10.1.2.0")
        #expect(result.warnings.isEmpty)
    }
}

struct ConfigSchemaTests {
    @Test func schemaMatchesDecoder() throws {
        let data = try Data(contentsOf: packageRoot.appendingPathComponent("config.schema.json"))
        let schema = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        let properties = try #require(schema["properties"] as? [String: [String: Any]])

        let full = NetworkConfig(bridgeInterface: "en0", dhcpStart: "192.168.168.1")
        let encoded = try #require(try JSONSerialization.jsonObject(with: JSONEncoder().encode(full)) as? [String: Any])
        #expect(Set(properties.keys).subtracting(["$schema"]) == Set(encoded.keys))

        // Every field is optional for the decoder, with the documented default.
        #expect(schema["required"] == nil)
        let decoded = try JSONDecoder().decode(NetworkConfig.self, from: Data("{}".utf8))
        #expect(decoded == NetworkConfig())
        let defaults = try #require(try JSONSerialization.jsonObject(with: JSONEncoder().encode(decoded)) as? [String: Any])
        for (key, property) in properties {
            guard let documented = property["default"] as? String else { continue }
            #expect(defaults[key] as? String == documented, "default of \(key)")
        }

        for mode in try #require(properties["mode"]?["enum"] as? [String]) {
            #expect(VMNetMode(rawValue: mode) != nil)
        }
        #expect(Set(try #require(properties["mode"]?["enum"] as? [String])) == Set(VMNetMode.allCases.map(\.rawValue)))
        #expect(properties["dhcpMode"]?["enum"] as? [String] == DHCPMode.allCases.map(\.rawValue))
    }
}

struct StateDirectoryTests {
    @Test func rejectsWritableOrForeignDirectories() throws {
        let dir = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }

        // /var/run is group-writable by `daemon` and must stay usable as a parent: only the
        // final "the directory itself" rule may reject it, not the check of the path leading there.
        let error = #expect(throws: ConfigError.self) { try StateDirectory.validate(path: "/var/run") }
        #expect(error?.description.contains("must not be group/other-writable") == true)
        #expect(throws: Never.self) { try StateDirectory.validate(path: "/usr/share") }
        #expect(throws: ConfigError.self) { try StateDirectory.validate(path: "/private/tmp") }
        #expect(throws: ConfigError.self) { try StateDirectory.validate(path: "relative") }

        try FileManager.default.setAttributes([.posixPermissions: 0o777], ofItemAtPath: dir.path)
        #expect(throws: ConfigError.self) { try StateDirectory.validate(path: dir.path, trustedUID: getuid()) }
        // Owned by the current user, which is not trusted by default.
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: dir.path)
        if getuid() != 0 {
            #expect(throws: ConfigError.self) { try StateDirectory.validate(path: dir.path) }
        }
    }

    @Test func instanceLockIsExclusive() throws {
        let dir = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let path = dir.appendingPathComponent("n.lock").path
        do {
            let first = try InstanceLock(path: path)
            #expect(throws: ConfigError.self) { _ = try InstanceLock(path: path) }
            withExtendedLifetime(first) {}
        }
        #expect(throws: Never.self) { _ = try InstanceLock(path: path) }
    }
}
