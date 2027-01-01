import Testing
import Foundation
import Darwin
@testable import VMNetCore

private final class TestClock: @unchecked Sendable {
    var date = Date(timeIntervalSince1970: 1_700_000_000)
    func advance(_ seconds: TimeInterval) { date += seconds }
}

/// A client whose sent frames can be read back from the other end of a socketpair.
private final class Port {
    let client: Client
    let peer: Int32

    init(_ role: ClientRole = .vz, name: String = "vm") {
        var fds: [Int32] = [0, 0]
        precondition(socketpair(AF_UNIX, role == .vz ? SOCK_DGRAM : SOCK_STREAM, 0, &fds) == 0)
        UnixSocket.setNonBlocking(fds[0])
        UnixSocket.setNonBlocking(fds[1])
        client = Client(role: role, name: name, fd: fds[0])
        peer = fds[1]
    }

    deinit {
        close(client.fd)
        close(peer)
    }

    func received() -> Data? {
        var buf = [UInt8](repeating: 0, count: 4096)
        let n = read(peer, &buf, buf.count)
        return n > 0 ? Data(buf[0..<n]) : nil
    }
}

private let broadcast: [UInt8] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
private let gateway: [UInt8] = [0xaa, 0xbb, 0xcc, 0, 0, 1]
private let macA: [UInt8] = [2, 0, 0, 0, 0, 0x0a]
private let macB: [UInt8] = [2, 0, 0, 0, 0, 0x0b]

private func frame(to dst: [UInt8], from src: [UInt8]) -> Data {
    Data(dst + src + [0x08, 0x00] + [UInt8](repeating: 0, count: 46))
}

struct L2SwitchTests {
    private let clock = TestClock()
    private let sw: L2Switch
    private let a = Port(name: "a")
    private let b = Port(name: "b")
    private let c = Port(name: "c")

    init() {
        let clock = clock
        sw = L2Switch(maxMACsPerClient: 4, now: { clock.date })
        for port in [a, b, c] { sw.addClient(port.client) }
    }

    private func drainAll() {
        for port in [a, b, c] { while port.received() != nil {} }
    }

    @Test func floodsBroadcastAndUnknownUnicast() {
        #expect(sw.forwardFromClient(frame: frame(to: broadcast, from: macA), sourceClientID: a.client.id))
        #expect(a.received() == nil)
        #expect(b.received() != nil)
        #expect(c.received() != nil)

        #expect(sw.forwardFromClient(frame: frame(to: macB, from: macA), sourceClientID: a.client.id))
        #expect(b.received() != nil)
        #expect(c.received() != nil)
    }

    @Test func unicastBetweenClientsStaysLocal() {
        _ = sw.forwardFromClient(frame: frame(to: broadcast, from: macB), sourceClientID: b.client.id)
        drainAll()
        let toVMNet = sw.forwardFromClient(frame: frame(to: macB, from: macA), sourceClientID: a.client.id)
        #expect(!toVMNet)
        #expect(b.received() != nil)
        #expect(c.received() == nil)
    }

    @Test func unicastToVMNetSideIsNotFloodedToClients() {
        sw.forwardFromVMNet(frame: frame(to: broadcast, from: gateway))
        drainAll()
        #expect(sw.forwardFromClient(frame: frame(to: gateway, from: macA), sourceClientID: a.client.id))
        #expect(b.received() == nil)
        #expect(c.received() == nil)
        #expect(sw.neighbors().first { $0.source == "vmnet" }?.mac == "aa:bb:cc:00:00:01")
        #expect(sw.neighbors().first { $0.source == "learned" }?.clientName == "a")
    }

    @Test func clientCannotTakeOverVMNetMAC() {
        sw.forwardFromVMNet(frame: frame(to: broadcast, from: gateway))
        _ = sw.forwardFromClient(frame: frame(to: broadcast, from: gateway), sourceClientID: c.client.id)
        drainAll()
        #expect(sw.forwardFromClient(frame: frame(to: gateway, from: macA), sourceClientID: a.client.id))
        #expect(c.received() == nil)
        #expect(sw.macs(clientID: c.client.id).isEmpty)
    }

    @Test func forwardsFromVMNetToLearnedClientOnly() {
        _ = sw.forwardFromClient(frame: frame(to: broadcast, from: macA), sourceClientID: a.client.id)
        drainAll()
        sw.forwardFromVMNet(frame: frame(to: macA, from: gateway))
        #expect(a.received() != nil)
        #expect(b.received() == nil)
    }

    @Test func entriesAgeOutForForwarding() {
        _ = sw.forwardFromClient(frame: frame(to: broadcast, from: macB), sourceClientID: b.client.id)
        clock.advance(301)
        drainAll()
        #expect(sw.forwardFromClient(frame: frame(to: macB, from: macA), sourceClientID: a.client.id))
        #expect(c.received() != nil)
        #expect(sw.macs(clientID: b.client.id).isEmpty)
    }

    @Test func removingAClientForgetsItsMACs() {
        _ = sw.forwardFromClient(frame: frame(to: broadcast, from: macB), sourceClientID: b.client.id)
        sw.removeClient(id: b.client.id)
        drainAll()
        #expect(sw.clientCount() == 2)
        #expect(sw.neighbors().isEmpty)
        _ = sw.forwardFromClient(frame: frame(to: macB, from: macA), sourceClientID: a.client.id)
        #expect(b.received() == nil)
        #expect(c.received() != nil)
    }

    @Test func macMoveIsLoggedAndTableIsBounded() {
        let warnings = TestLog()
        sw.onWarning = { warnings.append($0) }
        _ = sw.forwardFromClient(frame: frame(to: broadcast, from: macA), sourceClientID: a.client.id)
        _ = sw.forwardFromClient(frame: frame(to: broadcast, from: macA), sourceClientID: b.client.id)
        #expect(warnings.entries.count == 1)
        #expect(sw.macs(clientID: a.client.id).isEmpty)
        #expect(sw.macs(clientID: b.client.id) == ["02:00:00:00:00:0a"])

        for i in 0..<20 {
            clock.advance(1)
            _ = sw.forwardFromClient(frame: frame(to: broadcast, from: [2, 1, 0, 0, 0, UInt8(i)]), sourceClientID: c.client.id)
        }
        #expect(sw.macs(clientID: c.client.id).count == 4)
    }

    @Test func qemuClientsReceiveLengthPrefixedFrames() {
        let q = Port(.qemu)
        sw.addClient(q.client)
        let sent = frame(to: broadcast, from: macA)
        _ = sw.forwardFromClient(frame: sent, sourceClientID: a.client.id)
        #expect(q.received() == Data([0, 0, 0, UInt8(sent.count)]) + sent)
    }
}

private final class TestLog: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [String] = []
    var entries: [String] { lock.lock(); defer { lock.unlock() }; return storage }
    func append(_ s: String) { lock.lock(); storage.append(s); lock.unlock() }
}

struct QEMUFrameParserTests {
    private func packet(_ payload: [UInt8]) -> [UInt8] {
        let n = payload.count
        return [UInt8(n >> 24 & 0xff), UInt8(n >> 16 & 0xff), UInt8(n >> 8 & 0xff), UInt8(n & 0xff)] + payload
    }

    @Test func reassemblesFramesFromArbitraryChunks() throws {
        let first = [UInt8](repeating: 1, count: 60)
        let second = [UInt8](repeating: 2, count: 1514)
        let stream = packet(first) + packet(second)
        for chunkSize in [1, 3, 7, 64, 100, stream.count] {
            var parser = QEMUFrameParser()
            var frames: [Data] = []
            var offset = 0
            while offset < stream.count {
                parser.append(stream[offset..<min(offset + chunkSize, stream.count)])
                offset += chunkSize
                while let next = try parser.nextFrame() { frames.append(next) }
            }
            #expect(frames == [Data(first), Data(second)])
            #expect(parser.bufferedByteCount == 0)
        }
    }

    @Test func rejectsOversizedLengthPrefix() {
        for prefix: [UInt8] in [[0xff, 0xff, 0xff, 0xff], [0x00, 0x01, 0x00, 0x0e]] {
            var parser = QEMUFrameParser()
            parser.append(prefix)
            #expect(throws: QEMUFrameParser.ParseError.self) { _ = try parser.nextFrame() }
        }
        var parser = QEMUFrameParser()
        parser.append([0x00, 0x01, 0x00, 0x0d]) // exactly the maximum
        #expect(throws: Never.self) { _ = try parser.nextFrame() }
    }
}

private final class Signal: Sendable {
    let semaphore = DispatchSemaphore(value: 0)
    func wait() -> Bool { semaphore.wait(timeout: .now() + 5) == .success }
}

struct ClientIOTests {
    private func pair(_ type: Int32) -> (Int32, Int32) {
        var fds: [Int32] = [0, 0]
        precondition(socketpair(AF_UNIX, type, 0, &fds) == 0)
        UnixSocket.setNonBlocking(fds[0])
        UnixSocket.setNonBlocking(fds[1])
        return (fds[0], fds[1])
    }

    private func drain(_ fd: Int32, expecting total: Int) -> Int {
        var buf = [UInt8](repeating: 0, count: 65536)
        var received = 0
        let deadline = Date(timeIntervalSinceNow: 5)
        while received < total, Date() < deadline {
            let n = read(fd, &buf, buf.count)
            if n > 0 { received += n } else { usleep(500) }
        }
        return received
    }

    /// H1/H2: a full receiver must neither kill the client nor leave frames stuck in the queue.
    @Test(arguments: [SOCK_DGRAM, SOCK_STREAM])
    func queuedFramesAreDeliveredWithoutFurtherTraffic(type: Int32) {
        let (fd, peer) = pair(type)
        let queue = DispatchQueue(label: "test.io")
        let closed = Signal()
        let client = Client(role: type == SOCK_DGRAM ? .vz : .qemu, name: "t", fd: fd)
        client.startIO(queue: queue, onReadable: { _ in }, onClose: { _ in closed.semaphore.signal() })

        let frameCount = 100
        for _ in 0..<frameCount {
            #expect(client.enqueue(Data(repeating: 7, count: 1514), frameBytes: 1514))
            client.drainSendQueue()
        }
        #expect(!client.isClosed)
        #expect(client.snapshot().queuedBytes > 0)

        #expect(drain(peer, expecting: frameCount * 1514) == frameCount * 1514)
        #expect(queue.sync { client.snapshot().sentPackets } == UInt64(frameCount))
        #expect(!client.isClosed)

        client.close()
        client.close()
        #expect(closed.wait())
        close(peer)
    }

    @Test(arguments: [SOCK_DGRAM, SOCK_STREAM])
    func writeErrorClosesClient(type: Int32) {
        let (fd, peer) = pair(type)
        let closed = Signal()
        let client = Client(role: .vz, name: "t", fd: fd)
        client.startIO(queue: DispatchQueue(label: "test.io"), onReadable: { _ in }, onClose: { _ in closed.semaphore.signal() })
        #expect(UnixSocket.hasPeer(fd))
        close(peer)
        if type == SOCK_DGRAM { #expect(!UnixSocket.hasPeer(fd)) }
        client.enqueue(Data(repeating: 1, count: 100), frameBytes: 100)
        client.drainSendQueue()
        #expect(closed.wait())
        #expect(client.failureCode != nil)
        #expect(!client.enqueue(Data([1]), frameBytes: 1))
    }

    @Test func overflowingTheQueueCountsDrops() {
        let (fd, peer) = pair(SOCK_DGRAM)
        defer { close(fd); close(peer) }
        let client = Client(role: .vz, name: "t", fd: fd, maxQueueBytes: 4000)
        for _ in 0..<20 {
            client.enqueue(Data(repeating: 0, count: 1514), frameBytes: 1514)
            client.drainSendQueue()
        }
        #expect(!client.isClosed)
        #expect(client.snapshot().droppedPackets > 0)
        #expect(client.snapshot().queuedBytes <= 4000)
    }

    @Test func onlyConnectedUnixDatagramSocketsCanAttach() {
        let (d, dPeer) = pair(SOCK_DGRAM)
        let (s, sPeer) = pair(SOCK_STREAM)
        let unconnected = socket(AF_UNIX, SOCK_DGRAM, 0)
        let udp = socket(AF_INET, SOCK_DGRAM, 0)
        defer { for fd in [d, dPeer, s, sPeer, unconnected, udp] { close(fd) } }
        #expect(UnixSocket.isConnectedUnixDatagram(d))
        #expect(!UnixSocket.isConnectedUnixDatagram(s))
        #expect(!UnixSocket.isConnectedUnixDatagram(unconnected))
        #expect(!UnixSocket.isConnectedUnixDatagram(udp))
    }
}
