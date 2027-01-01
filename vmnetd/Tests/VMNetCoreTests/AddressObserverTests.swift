import Testing
import Foundation
@testable import VMNetCore

struct AddressObserverTests {
    @Test func observesARP() {
        let obs = AddressObserver()
        // Ethernet dst(6) src(6) ethertype(2) + ARP payload
        var frame = Data(repeating: 0, count: 14 + 28)
        // src MAC 02:00:00:00:00:01
        frame[6] = 0x02; frame[7] = 0x00; frame[8] = 0x00; frame[9] = 0x00; frame[10] = 0x00; frame[11] = 0x01
        frame[12] = 0x08; frame[13] = 0x06 // ARP
        let arp = 14
        frame[arp+0] = 0x00; frame[arp+1] = 0x01 // htype ethernet
        frame[arp+2] = 0x08; frame[arp+3] = 0x00 // ptype ipv4
        frame[arp+4] = 6; frame[arp+5] = 4
        frame[arp+6] = 0x00; frame[arp+7] = 0x01 // opcode request
        // sender mac
        frame[arp+8] = 0x02; frame[arp+9] = 0x00; frame[arp+10] = 0x00; frame[arp+11] = 0x00; frame[arp+12] = 0x00; frame[arp+13] = 0x01
        // sender ip 192.168.168.10
        frame[arp+14] = 192; frame[arp+15] = 168; frame[arp+16] = 168; frame[arp+17] = 10

        obs.observe(frame: frame, clientName: "vm1")
        let leases = obs.snapshot()
        #expect(leases.count == 1)
        #expect(leases[0].mac == "02:00:00:00:00:01")
        #expect(leases[0].ipv4 == ["192.168.168.10"])
        #expect(leases[0].sources.contains("arp"))
        #expect(leases[0].clientName == "vm1")
    }

    @Test func observesDHCPv4AckUsesClientMAC() {
        let obs = AddressObserver()
        // Build minimal Ethernet + IPv4 + UDP + DHCP ACK
        var frame = Data(repeating: 0, count: 14 + 20 + 8 + 300)
        // ethernet src = server mac, dst = broadcast
        frame[0] = 0xff; frame[1] = 0xff; frame[2] = 0xff; frame[3] = 0xff; frame[4] = 0xff; frame[5] = 0xff
        frame[6] = 0xaa; frame[7] = 0xbb; frame[8] = 0xcc; frame[9] = 0x00; frame[10] = 0x00; frame[11] = 0x01 // server
        frame[12] = 0x08; frame[13] = 0x00
        let ip = 14
        frame[ip] = 0x45 // v4 ihl=5
        let totalLen = 20 + 8 + 300
        frame[ip+2] = UInt8((totalLen >> 8) & 0xff)
        frame[ip+3] = UInt8(totalLen & 0xff)
        frame[ip+9] = 17 // udp
        // src ip 192.168.168.1
        frame[ip+12] = 192; frame[ip+13] = 168; frame[ip+14] = 168; frame[ip+15] = 1
        // dst ip 255.255.255.255
        frame[ip+16] = 255; frame[ip+17] = 255; frame[ip+18] = 255; frame[ip+19] = 255
        let udp = ip + 20
        frame[udp] = 0x00; frame[udp+1] = 67 // src port 67
        frame[udp+2] = 0x00; frame[udp+3] = 68 // dst port 68
        let udpLen = 8 + 300
        frame[udp+4] = UInt8((udpLen >> 8) & 0xff)
        frame[udp+5] = UInt8(udpLen & 0xff)
        let dhcp = udp + 8
        frame[dhcp] = 2 // boot reply
        frame[dhcp+1] = 1 // ethernet
        frame[dhcp+2] = 6 // mac len
        // yiaddr 192.168.168.50
        frame[dhcp+16] = 192; frame[dhcp+17] = 168; frame[dhcp+18] = 168; frame[dhcp+19] = 50
        // chaddr client mac 02:00:00:00:00:02
        frame[dhcp+28] = 0x02; frame[dhcp+29] = 0x00; frame[dhcp+30] = 0x00; frame[dhcp+31] = 0x00; frame[dhcp+32] = 0x00; frame[dhcp+33] = 0x02
        // magic cookie
        frame[dhcp+236] = 99; frame[dhcp+237] = 130; frame[dhcp+238] = 83; frame[dhcp+239] = 99
        // options: DHCP message type ACK (53,1,5)
        frame[dhcp+240] = 53; frame[dhcp+241] = 1; frame[dhcp+242] = 5
        // hostname option 12, len 4, "vm02"
        frame[dhcp+243] = 12; frame[dhcp+244] = 4; frame[dhcp+245] = UInt8(ascii: "v"); frame[dhcp+246] = UInt8(ascii: "m"); frame[dhcp+247] = UInt8(ascii: "0"); frame[dhcp+248] = UInt8(ascii: "2")
        frame[dhcp+249] = 255 // end

        obs.observe(frame: frame)
        let leases = obs.snapshot()
        #expect(leases.count == 1)
        #expect(leases[0].mac == "02:00:00:00:00:02")
        #expect(leases[0].ipv4 == ["192.168.168.50"])
        #expect(leases[0].hostname == "vm02")
        #expect(leases[0].sources.contains("dhcpv4"))
    }

    private let guestA: [UInt8] = [2, 0, 0, 0, 0, 0x0a]
    private let guestB: [UInt8] = [2, 0, 0, 0, 0, 0x0b]
    private let server: [UInt8] = [0xaa, 0xbb, 0xcc, 0, 0, 1]

    private func arp(from mac: [UInt8], ip: UInt8) -> Data {
        let header: [UInt8] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff] + mac + [0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 1]
        return Data(header + mac + [192, 168, 168, ip] + [UInt8](repeating: 0, count: 10))
    }

    private func dhcp(type: UInt8, from src: [UInt8], chaddr: [UInt8], yiaddr: UInt8 = 0, hostname: String = "") -> Data {
        let isReply = type == 2 || type == 5 || type == 6
        var payload = [UInt8](repeating: 0, count: 240)
        payload[0] = isReply ? 2 : 1
        payload[1] = 1
        payload[2] = 6
        if yiaddr != 0 { payload.replaceSubrange(16..<20, with: [192, 168, 168, yiaddr]) }
        payload.replaceSubrange(28..<34, with: chaddr)
        payload.replaceSubrange(236..<240, with: [99, 130, 83, 99])
        payload += [53, 1, type, 50, 4, 192, 168, 168, 77]
        if !hostname.isEmpty { payload += [12, UInt8(hostname.utf8.count)] + Array(hostname.utf8) }
        payload.append(255)
        let udpLen = 8 + payload.count
        var ip = [UInt8](repeating: 0, count: 20)
        ip[0] = 0x45
        ip[9] = 17
        let ports: [UInt8] = isReply ? [0, 67, 0, 68] : [0, 68, 0, 67]
        let udp = ports + [UInt8(udpLen >> 8), UInt8(udpLen & 0xff), 0, 0]
        return Data([0xff, 0xff, 0xff, 0xff, 0xff, 0xff] + src + [0x08, 0x00] + ip + udp + payload)
    }

    @Test func addressFromDHCPOnlyOnAck() {
        let obs = AddressObserver()
        let client = UUID()
        obs.observe(frame: dhcp(type: 3, from: guestA, chaddr: guestA, hostname: "a"), clientID: client)
        obs.observe(frame: dhcp(type: 2, from: server, chaddr: guestA, yiaddr: 60))
        obs.observe(frame: dhcp(type: 6, from: server, chaddr: guestA))
        #expect(obs.snapshot().first?.ipv4 == [])
        #expect(obs.snapshot().first?.hostname == "a")

        obs.observe(frame: dhcp(type: 5, from: server, chaddr: guestA, yiaddr: 60))
        #expect(obs.snapshot().first?.ipv4 == ["192.168.168.60"])
        obs.observe(frame: dhcp(type: 5, from: server, chaddr: guestA, yiaddr: 61))
        #expect(obs.snapshot().first?.ipv4 == ["192.168.168.61"])
        #expect(obs.snapshot().first?.clientID == client.uuidString)
        #expect(obs.snapshot().count == 1)
    }

    @Test func guestsCannotCreateEntriesForOtherMACs() {
        let obs = AddressObserver()
        let client = UUID()
        obs.observe(frame: dhcp(type: 3, from: guestA, chaddr: guestB, hostname: "x"), clientID: client)
        obs.observe(frame: dhcp(type: 5, from: guestA, chaddr: guestB, yiaddr: 60), clientID: client)
        obs.observe(frame: dhcp(type: 5, from: guestA, chaddr: guestA, yiaddr: 61), clientID: client)
        #expect(obs.snapshot().isEmpty)
    }

    @Test func addressesAgeIndividually() {
        let clock = Clock()
        let obs = AddressObserver(agingSeconds: 100, now: { clock.date })
        obs.observe(frame: arp(from: guestA, ip: 10))
        clock.date += 60
        obs.observe(frame: arp(from: guestA, ip: 11))
        #expect(obs.snapshot().first?.ipv4 == ["192.168.168.10", "192.168.168.11"])
        #expect(obs.snapshot().first?.addressLastSeen.count == 2)
        clock.date += 60
        #expect(obs.snapshot().first?.ipv4 == ["192.168.168.11"])
        clock.date += 60
        #expect(obs.snapshot().isEmpty)
    }

    @Test func tableSizeIsLimited() {
        let clock = Clock()
        let obs = AddressObserver(maxRecords: 3, maxAddressesPerFamily: 2, now: { clock.date })
        obs.observe(frame: arp(from: guestA, ip: 1), clientID: UUID())
        for i in 0..<10 {
            clock.date += 1
            obs.observe(frame: arp(from: [2, 9, 0, 0, 0, UInt8(i)], ip: UInt8(20 + i)))
        }
        #expect(obs.snapshot().count == 3)
        // Records of local clients are evicted last.
        #expect(obs.snapshot().contains { $0.mac == "02:00:00:00:00:0a" })
        for i in 0..<5 {
            clock.date += 1
            obs.observe(frame: arp(from: guestA, ip: UInt8(100 + i)))
        }
        #expect(obs.snapshot().first { $0.mac == "02:00:00:00:00:0a" }?.ipv4 == ["192.168.168.103", "192.168.168.104"])
    }
}

private final class Clock: @unchecked Sendable {
    var date = Date(timeIntervalSince1970: 1_700_000_000)
}
