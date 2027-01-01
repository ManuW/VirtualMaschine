import Testing
import Foundation
import Darwin
@testable import VMNetCore

struct ThroughputTests {
    private func makeSocketPair() throws -> (Int32, Int32) {
        var fds: [Int32] = [0, 0]
        let rc = socketpair(AF_UNIX, SOCK_STREAM, 0, &fds)
        #expect(rc == 0)
        return (fds[0], fds[1])
    }

    @Test func throughputHistoryComputesPerMinuteDeltas() throws {
        let (a, b) = try makeSocketPair()
        defer { close(a); close(b) }

        let client = Client(role: .vz, name: "vz-test", fd: a)
        let base = Date(timeIntervalSince1970: 1_700_000_000)

        client.sampleThroughput(now: base)

        // Receive 1200 bytes (3 frames of 400)
        client.recordReceived(bytes: 400)
        client.recordReceived(bytes: 400)
        client.recordReceived(bytes: 400)

        // Send one 600-byte frame
        #expect(client.enqueue(Data(repeating: 0x42, count: 600), frameBytes: 600))
        client.drainSendQueue()

        // Drain the peer side so send succeeds fully.
        var buf = [UInt8](repeating: 0, count: 1024)
        _ = read(b, &buf, buf.count)

        // Next minute sample
        client.sampleThroughput(now: base.addingTimeInterval(60))

        let snap = client.snapshot()
        #expect(snap.receivedBytes == 1200)
        #expect(snap.receivedPackets == 3)
        #expect(snap.sentBytes == 600)
        #expect(snap.sentPackets == 1)
        #expect(snap.rxBps1m == 20)   // 1200 / 60
        #expect(snap.txBps1m == 10)   // 600 / 60
        #expect(snap.throughputHistory1m.count == 1)
        #expect(snap.throughputHistory1m.first?.rxBytes == 1200)
        #expect(snap.throughputHistory1m.first?.txBytes == 600)
    }

    @Test func ringBufferKeepsLast32Samples() throws {
        let (a, b) = try makeSocketPair()
        defer { close(a); close(b) }
        let client = Client(role: .vz, name: "vz-test", fd: a)
        let base = Date(timeIntervalSince1970: 1_700_000_000)

        // 40 samples => 39 deltas max, but ring keeps 32 samples => 31 deltas
        for i in 0..<40 {
            client.recordReceived(bytes: 60) // 1 B/s per minute
            client.sampleThroughput(now: base.addingTimeInterval(Double(i) * 60))
        }

        let snap = client.snapshot()
        #expect(snap.throughputHistory1m.count == 31)
        #expect(snap.rxBps1m == 1)
    }
}
