import Testing
import Foundation
@testable import VMNetCore

struct ConfigTests {
    @Test func defaults() {
        let config = NetworkConfig()
        #expect(config.dhcpMode == .vmnet)
        #expect(config.dhcpEnabled == true)
        #expect(config.stateDir == "/var/run/vmnetd")
        #expect(config.dataSocketPath == "/var/run/vmnetd/hostonly.sock")
        #expect(config.controlSocketPath == "/var/run/vmnetd/hostonly.ctl.sock")
    }

    @Test func decodesLegacyDHCPEnabledTrue() throws {
        let json = """
        {"name":"n1","mode":"host-only","dhcpEnabled":true}
        """
        let config = try JSONDecoder().decode(NetworkConfig.self, from: Data(json.utf8))
        #expect(config.dhcpMode == .vmnet)
    }

    @Test func rejectsUnsupportedDHCPMode() {
        let json = """
        {"name":"n1","mode":"host-only","dhcpMode":"custom"}
        """
        #expect(throws: DecodingError.self) {
            _ = try JSONDecoder().decode(NetworkConfig.self, from: Data(json.utf8))
        }
    }

    @Test func encodesLegacyBoolForCompatibility() throws {
        let config = NetworkConfig(dhcpMode: .vmnet)
        let data = try JSONEncoder().encode(config)
        let obj = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        #expect(obj["dhcpMode"] as? String == "vmnet")
        #expect(obj["dhcpEnabled"] as? Bool == true)
    }

    @Test func cliValueMapping() {
        #expect(DHCPMode(cliValue: "on") == .vmnet)
        #expect(DHCPMode(cliValue: "vmnet") == .vmnet)
        #expect(DHCPMode(cliValue: "off") == .off)
        #expect(DHCPMode(cliValue: "custom") == nil)
        #expect(DHCPMode(cliValue: "nope") == nil)
    }
}
