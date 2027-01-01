//
//  IsolatedNetworkDHCPTests.swift
//  VirtualMaschineTests
//

import Foundation
import Testing
@testable import VirtualMaschine

@Suite
@MainActor
struct IsolatedNetworkDHCPTests {
    private let configuration = IsolatedNetworkConfiguration(name: "test", dhcpV6Enabled: true, raEnabled: true)

    private func makeV4() throws -> IsolatedNetworkDHCPv4Server {
        try #require(IsolatedNetworkDHCPv4Server(config: configuration))
    }

    private func makeV6() throws -> IsolatedNetworkDHCPv6RAService {
        try #require(IsolatedNetworkDHCPv6RAService(config: configuration))
    }

    /// yiaddr of a reply: Ethernet 14 + IPv4 20 + UDP 8 + 16.
    private func offeredIP(_ reply: Data) -> [UInt8] { Array([UInt8](reply)[58..<62]) }

    private func dhcpType(_ reply: Data) -> UInt8? { option(53, in: reply)?.first }

    private func option(_ code: UInt8, in reply: Data) -> [UInt8]? {
        let bytes = [UInt8](reply)
        var index = 42 + 240
        while index + 1 < bytes.count && bytes[index] != 255 {
            let length = Int(bytes[index + 1])
            if bytes[index] == code { return Array(bytes[(index + 2)..<(index + 2 + length)]) }
            index += 2 + length
        }
        return nil
    }

    private func lease(_ server: IsolatedNetworkDHCPv4Server, mac: [UInt8]) throws -> [UInt8] {
        let offer = try #require(server.handle(frame: TestFrames.dhcpv4(type: 1, mac: mac)).first)
        let address = offeredIP(offer)
        let ack = try #require(server.handle(frame: TestFrames.dhcpv4(type: 3, mac: mac, requestedIP: address)).first)
        #expect(dhcpType(ack) == 5)
        return address
    }

    // MARK: - DHCPv4 parser

    @Test(arguments: [0, 1, 7, 8, 9, 100, 247, 60_000])
    func rejectsInvalidUDPLength(length: Int) throws {
        let server = try makeV4()
        #expect(server.handle(frame: TestFrames.dhcpv4(type: 1, mac: TestFrames.mac(1), udpLength: length)).isEmpty)
    }

    @Test func rejectsInvalidTotalLengthAndFragments() throws {
        let server = try makeV4()
        let mac = TestFrames.mac(1)
        for total in [0, 19, 27, 100, 60_000] {
            #expect(server.handle(frame: TestFrames.dhcpv4(type: 1, mac: mac, totalLength: total)).isEmpty)
        }
        #expect(server.handle(frame: TestFrames.dhcpv4(type: 1, mac: mac, fragmentField: 0x2000)).isEmpty)
        #expect(server.handle(frame: TestFrames.dhcpv4(type: 1, mac: mac, fragmentField: 0x0001)).isEmpty)
        // "Don't fragment" is fine.
        #expect(!server.handle(frame: TestFrames.dhcpv4(type: 1, mac: mac, fragmentField: 0x4000)).isEmpty)
    }

    @Test func parsersSurviveRandomTruncatedAndMutatedFrames() throws {
        let v4 = try makeV4()
        let v6 = try makeV6()
        var random = SeededGenerator(seed: 42)

        let mac = TestFrames.mac(9)
        let templates = [
            TestFrames.dhcpv4(type: 1, mac: mac),
            TestFrames.dhcpv4(type: 3, mac: mac, requestedIP: [192, 168, 56, 100]),
            TestFrames.dhcpv6(type: 1, mac: mac, options: [(1, [0, 1, 2, 3]), (3, [UInt8](repeating: 1, count: 12))]),
            TestFrames.dhcpv6(type: 4, mac: mac, options: [(1, [9]), (3, [UInt8](repeating: 0, count: 12) + [0, 5, 0, 24] + [UInt8](repeating: 2, count: 24))]),
            TestFrames.ipv6(mac: mac, nextHeader: 58, payload: [133, 0, 0, 0, 0, 0, 0, 0])
        ]

        for template in templates {
            for length in 0...template.count {
                _ = v4.handle(frame: template.prefix(length))
                _ = v6.handle(frame: template.prefix(length))
            }
        }

        for _ in 0..<20_000 {
            var frame = [UInt8](templates.randomElement(using: &random)!)
            for _ in 0..<Int.random(in: 1...8, using: &random) {
                // Favour the headers and length fields.
                let limit = Bool.random(using: &random) ? min(frame.count, 80) : frame.count
                frame[Int.random(in: 0..<limit, using: &random)] = UInt8.random(in: .min ... .max, using: &random)
            }
            if Bool.random(using: &random) {
                frame.removeLast(Int.random(in: 0..<frame.count, using: &random))
            }
            _ = v4.handle(frame: Data(frame))
            _ = v6.handle(frame: Data(frame))
        }

        for _ in 0..<2_000 {
            let frame = Data((0..<Int.random(in: 0...600, using: &random)).map { _ in UInt8.random(in: .min ... .max, using: &random) })
            _ = v4.handle(frame: frame)
            _ = v6.handle(frame: frame)
        }
    }

    // MARK: - DHCPv4 leases

    @Test func reservesOffersAndNeverHandsOutALeasedAddress() throws {
        let server = try makeV4()
        let first = try #require(server.handle(frame: TestFrames.dhcpv4(type: 1, mac: TestFrames.mac(1))).first)
        let second = try #require(server.handle(frame: TestFrames.dhcpv4(type: 1, mac: TestFrames.mac(2))).first)
        #expect(offeredIP(first) != offeredIP(second))

        let nak = try #require(server.handle(frame: TestFrames.dhcpv4(type: 3, mac: TestFrames.mac(2), requestedIP: offeredIP(first))).first)
        #expect(dhcpType(nak) == 6)
        #expect(option(51, in: nak) == nil)
        #expect(Array(nak.prefix(6)) == TestFrames.broadcast)
    }

    @Test func leasesSurviveAConfigurationChange() throws {
        let server = try makeV4()
        let address = try lease(server, mac: TestFrames.mac(1))

        var changed = configuration
        changed.dhcpV4LeaseSeconds = 7200
        let replacement = try #require(IsolatedNetworkDHCPv4Server(config: changed))
        replacement.adoptBindings(from: server)

        #expect(replacement.activeLeases().count == 1)
        let other = try lease(replacement, mac: TestFrames.mac(2))
        #expect(other != address)
    }

    @Test func extremeSettingsDoNotTrap() throws {
        var extreme = configuration
        extreme.dhcpV4LeaseSeconds = Int.max
        extreme.dhcpV4Subnet = "255.255.255.255"
        extreme.dhcpV4Mask = "255.255.255.255"
        extreme.dhcpV4DNSServers = Array(repeating: "10.0.0.1", count: 100)
        let server = try #require(IsolatedNetworkDHCPv4Server(config: extreme))
        #expect(!server.handle(frame: TestFrames.dhcpv4(type: 1, mac: TestFrames.mac(1))).isEmpty)
    }

    // MARK: - DHCPv6

    private let duid: [UInt8] = [0, 3, 0, 1, 2, 0, 0, 0, 0, 1]
    private let identityAssociation = [UInt8](repeating: 0, count: 12)

    /// Message type of a reply: Ethernet 14 + IPv6 40 + UDP 8.
    private func messageType(_ reply: Data) -> UInt8 { [UInt8](reply)[62] }

    @Test func requestAndRenewExtendTheLease() throws {
        let service = try makeV6()
        let options: [(UInt16, [UInt8])] = [(1, duid), (3, identityAssociation)]
        let mac = TestFrames.mac(1)

        _ = service.handle(frame: TestFrames.dhcpv6(type: 1, mac: mac, options: options))
        let offered = try #require(service.activeLeases().first)
        #expect(offered.expiresAt < Date().addingTimeInterval(120))

        _ = service.handle(frame: TestFrames.dhcpv6(type: 3, mac: mac, options: options))
        let leased = try #require(service.activeLeases().first)
        #expect(leased.expiresAt > Date().addingTimeInterval(3500))

        Thread.sleep(forTimeInterval: 0.05)
        _ = service.handle(frame: TestFrames.dhcpv6(type: 5, mac: mac, options: options))
        let renewed = try #require(service.activeLeases().first)
        #expect(renewed.expiresAt > leased.expiresAt)
        #expect(renewed.ip == leased.ip)
    }

    @Test func releaseIsAnsweredAndFreesTheLease() throws {
        let service = try makeV6()
        let mac = TestFrames.mac(1)
        _ = service.handle(frame: TestFrames.dhcpv6(type: 3, mac: mac, options: [(1, duid), (3, identityAssociation)]))
        #expect(service.activeLeases().count == 1)

        let reply = try #require(service.handle(frame: TestFrames.dhcpv6(type: 8, mac: mac, options: [(1, duid)])).first)
        #expect(messageType(reply) == 7)
        #expect(service.activeLeases().isEmpty)
    }

    @Test func informationRequestNeedsNoClientIdentifier() throws {
        let service = try makeV6()
        let reply = service.handle(frame: TestFrames.dhcpv6(type: 11, mac: TestFrames.mac(1), options: []))
        #expect(reply.count == 1)
        #expect(service.activeLeases().isEmpty)
    }

    @Test func rejectsOversizedClientIdentifier() throws {
        let service = try makeV6()
        // Echoing this used to overflow the 16-bit UDP length.
        let huge = [UInt8](repeating: 1, count: 65_500)
        var message = TestFrames.dhcpv6(type: 1, mac: TestFrames.mac(1), options: [(1, huge)])
        #expect(service.handle(frame: message).isEmpty)
        message = TestFrames.dhcpv6(type: 1, mac: TestFrames.mac(1), options: [(1, [UInt8](repeating: 1, count: 131))])
        #expect(service.handle(frame: message).isEmpty)
    }

    @Test func solicitationFromUnspecifiedAddressIsAnsweredToAllNodes() throws {
        let service = try makeV6()
        let solicitation = TestFrames.ipv6(
            mac: TestFrames.mac(1),
            source: [UInt8](repeating: 0, count: 16),
            nextHeader: 58,
            payload: [133, 0, 0, 0, 0, 0, 0, 0]
        )
        let advertisement = try #require(service.handle(frame: solicitation).first)
        #expect(Array(advertisement.prefix(6)) == [0x33, 0x33, 0, 0, 0, 1])
    }
}
