import Foundation

/// The launchd job written by `vmnetctl install-daemon`.
public enum LaunchDaemonPlist {
    public static func data(label: String, prefix: String, configPath: String) throws -> Data {
        let job: [String: Any] = [
            "Label": label,
            "ProgramArguments": ["\(prefix)/bin/vmnetd", "--config", configPath],
            "RunAtLoad": true,
            // Restart after crashes, but not after a clean exit (`vmnetctl shutdown`).
            "KeepAlive": ["SuccessfulExit": false],
            "UserName": "root",
            "StandardOutPath": "/var/log/vmnetd/\(label).stdout.log",
            "StandardErrorPath": "/var/log/vmnetd/\(label).stderr.log",
            "ProcessType": "Interactive",
        ]
        return try PropertyListSerialization.data(fromPropertyList: job, format: .xml, options: 0)
    }
}
