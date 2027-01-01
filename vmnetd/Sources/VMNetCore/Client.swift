import Foundation
import Darwin

public enum ClientRole: String, Codable, Sendable {
    case qemu
    case vz
    case control
}

public struct ThroughputSample: Codable, Sendable {
    public var timestamp: UInt64
    public var rxBytes: UInt64
    public var txBytes: UInt64
    public var rxPackets: UInt64
    public var txPackets: UInt64

    public init(timestamp: UInt64, rxBytes: UInt64, txBytes: UInt64, rxPackets: UInt64, txPackets: UInt64) {
        self.timestamp = timestamp
        self.rxBytes = rxBytes
        self.txBytes = txBytes
        self.rxPackets = rxPackets
        self.txPackets = txPackets
    }
}

public struct ThroughputPoint: Codable, Sendable {
    public var timestamp: UInt64
    public var rxBytes: UInt64
    public var txBytes: UInt64
    public var rxPackets: UInt64
    public var txPackets: UInt64
}

private struct SendChunk {
    var data: Data
    var frameBytes: Int
    var framePackets: Int
}

public final class Client: @unchecked Sendable {
    public let id: UUID
    public let role: ClientRole
    public let name: String
    public let fd: Int32
    public let connectedAt: Date

    private let lock = NSLock()
    private var sendQueue: [SendChunk] = []
    private var sendHead = 0 // index of the oldest unsent chunk
    private var queuedBytes: Int = 0
    private var droppedPackets: UInt64 = 0
    private var sentPackets: UInt64 = 0
    private var sentBytes: UInt64 = 0
    private var receivedPackets: UInt64 = 0
    private var receivedBytes: UInt64 = 0
    private var closed = false
    private var failure: Int32?

    // I/O state, set up by startIO().
    private let isStream: Bool
    private var ioQueue: DispatchQueue?
    private var readSource: DispatchSourceRead?
    private var writeSource: DispatchSourceWrite?
    private var writeSourceArmed = false
    private var retryPending = false
    private var retryDelayMillis = 1
    private static let maxRetryDelayMillis = 50

    // Throughput ring buffer (minute samples of cumulative counters).
    private var throughputSamples: [ThroughputSample] = []
    private var throughputCapacity: Int = 32

    /// QEMU stream framing state. Only touched from the daemon's I/O queue.
    public var frameParser = QEMUFrameParser()

    public let maxQueueBytes: Int

    public init(id: UUID = UUID(), role: ClientRole, name: String, fd: Int32, maxQueueBytes: Int = 1024 * 1024) {
        self.id = id
        self.role = role
        self.name = name
        self.fd = fd
        self.connectedAt = Date()
        self.maxQueueBytes = maxQueueBytes
        self.isStream = UnixSocket.socketType(fd) == SOCK_STREAM
        UnixSocket.disableSIGPIPE(fd)
    }

    /// Takes ownership of `fd`: watches it for input, flushes the send queue when the socket
    /// accepts data again, and closes it after `close()`. `onClose` runs once on `queue`.
    public func startIO(
        queue: DispatchQueue,
        onReadable: @escaping @Sendable (Client) -> Void,
        onClose: @escaping @Sendable (Client) -> Void
    ) {
        let fd = self.fd
        // The fd must stay open until both sources are cancelled.
        let sources = DispatchGroup()

        let read = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        read.setEventHandler { [weak self] in
            guard let self, !self.isClosed else { return }
            onReadable(self)
        }
        sources.enter()
        read.setCancelHandler { sources.leave() }

        let write = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: queue)
        write.setEventHandler { [weak self] in self?.drainSendQueue() }
        sources.enter()
        write.setCancelHandler { sources.leave() }

        sources.notify(queue: queue) {
            Darwin.close(fd)
            onClose(self)
        }

        lock.lock()
        ioQueue = queue
        readSource = read
        writeSource = write // stays suspended until a write would block
        lock.unlock()
        read.resume()
    }

    /// Stops sending and, if `startIO` was used, tears down the sources and closes the fd.
    /// Safe to call repeatedly and from any thread.
    public func close() {
        lock.lock()
        closed = true
        sendQueue.removeAll()
        sendHead = 0
        queuedBytes = 0
        let read = readSource
        let write = writeSource
        let armed = writeSourceArmed
        readSource = nil
        writeSource = nil
        writeSourceArmed = false
        lock.unlock()

        read?.cancel()
        if let write {
            write.cancel()
            // A suspended source never runs its cancel handler.
            if !armed { write.resume() }
        }
    }

    public var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }; return closed
    }

    /// errno of the write that made the client fail, if any.
    public var failureCode: Int32? {
        lock.lock(); defer { lock.unlock() }; return failure
    }

    public func recordReceived(bytes: Int) {
        lock.lock(); receivedPackets += 1; receivedBytes += UInt64(bytes); lock.unlock()
    }

    /// Enqueue one logical Ethernet frame. `data` is the bytes to write to the socket
    /// (may include protocol framing, e.g. QEMU length header). `frameBytes` is the
    /// Ethernet frame size used for throughput accounting.
    @discardableResult
    public func enqueue(_ data: Data, frameBytes: Int) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if closed { return false }
        if queuedBytes + data.count > maxQueueBytes {
            droppedPackets += 1
            return false
        }
        sendQueue.append(SendChunk(data: data, frameBytes: frameBytes, framePackets: 1))
        queuedBytes += data.count
        return true
    }

    public func drainSendQueue() {
        lock.lock()
        var waitForWritable = false
        var backpressure = false
        var fatal = false

        sending: while !closed, sendHead < sendQueue.count {
            var chunk = sendQueue[sendHead]
            let (result, error) = chunk.data.withUnsafeBytes { raw -> (Int, Int32) in
                let n = write(fd, raw.baseAddress, raw.count)
                return (n, n < 0 ? errno : 0)
            }
            if result == chunk.data.count {
                queuedBytes -= chunk.data.count
                sentPackets += UInt64(chunk.framePackets)
                sentBytes += UInt64(chunk.frameBytes)
                popChunkLocked()
                retryDelayMillis = 1
                continue
            }
            if result >= 0 {
                // partial write: keep remainder, do not count as sent frame yet
                chunk.data = Data(chunk.data.dropFirst(result))
                queuedBytes -= result
                sendQueue[sendHead] = chunk
                waitForWritable = true
                break
            }
            switch error {
            case EINTR:
                continue
            case EAGAIN where isStream:
                waitForWritable = true
            case EAGAIN, ENOBUFS, ENOMEM:
                // Datagram sockets report a full receiver as ENOBUFS but stay "writable",
                // so a write source would spin. Retry on a timer instead.
                backpressure = true
            case EMSGSIZE:
                droppedPackets += 1
                queuedBytes -= chunk.data.count
                popChunkLocked()
                continue
            default:
                failure = error
                fatal = true
            }
            break sending
        }

        setWriteSourceArmedLocked(waitForWritable)
        if backpressure { scheduleRetryLocked() }
        lock.unlock()

        if fatal { close() }
    }

    private func popChunkLocked() {
        sendQueue[sendHead].data = Data()
        sendHead += 1
        // Compact rarely: removeFirst is O(n).
        if sendHead == sendQueue.count {
            sendQueue.removeAll(keepingCapacity: true)
            sendHead = 0
        } else if sendHead >= 256 {
            sendQueue.removeFirst(sendHead)
            sendHead = 0
        }
    }

    private func setWriteSourceArmedLocked(_ armed: Bool) {
        guard let writeSource, armed != writeSourceArmed else { return }
        writeSourceArmed = armed
        if armed { writeSource.resume() } else { writeSource.suspend() }
    }

    private func scheduleRetryLocked() {
        guard !retryPending, let ioQueue else { return }
        retryPending = true
        let delay = retryDelayMillis
        retryDelayMillis = min(delay * 2, Self.maxRetryDelayMillis)
        ioQueue.asyncAfter(deadline: .now() + .milliseconds(delay)) { [weak self] in
            guard let self else { return }
            self.lock.lock()
            self.retryPending = false
            self.lock.unlock()
            self.drainSendQueue()
        }
    }

    public func sampleThroughput(now: Date = Date()) {
        let ts = UInt64(now.timeIntervalSince1970)
        lock.lock()
        let sample = ThroughputSample(
            timestamp: ts,
            rxBytes: receivedBytes,
            txBytes: sentBytes,
            rxPackets: receivedPackets,
            txPackets: sentPackets
        )
        throughputSamples.append(sample)
        if throughputSamples.count > throughputCapacity {
            throughputSamples.removeFirst(throughputSamples.count - throughputCapacity)
        }
        lock.unlock()
    }

    private func throughputHistoryLocked() -> (lastMinuteRxBps: UInt64, lastMinuteTxBps: UInt64, lastMinuteRxPps: UInt64, lastMinuteTxPps: UInt64, history: [ThroughputPoint]) {
        guard throughputSamples.count >= 2 else {
            return (0, 0, 0, 0, [])
        }
        var points: [ThroughputPoint] = []
        points.reserveCapacity(throughputSamples.count - 1)
        var lastDt: UInt64 = 60
        for i in 1..<throughputSamples.count {
            let prev = throughputSamples[i - 1]
            let cur = throughputSamples[i]
            let dt = cur.timestamp > prev.timestamp ? (cur.timestamp - prev.timestamp) : 60
            lastDt = dt
            let rxB = cur.rxBytes >= prev.rxBytes ? (cur.rxBytes - prev.rxBytes) : 0
            let txB = cur.txBytes >= prev.txBytes ? (cur.txBytes - prev.txBytes) : 0
            let rxP = cur.rxPackets >= prev.rxPackets ? (cur.rxPackets - prev.rxPackets) : 0
            let txP = cur.txPackets >= prev.txPackets ? (cur.txPackets - prev.txPackets) : 0
            points.append(ThroughputPoint(timestamp: cur.timestamp, rxBytes: rxB, txBytes: txB, rxPackets: rxP, txPackets: txP))
        }
        let last = points.last
        let dt = max(lastDt, 1)
        let rxBps = (last?.rxBytes ?? 0) / dt
        let txBps = (last?.txBytes ?? 0) / dt
        let rxPps = (last?.rxPackets ?? 0) / dt
        let txPps = (last?.txPackets ?? 0) / dt
        return (rxBps, txBps, rxPps, txPps, points)
    }

    public func snapshot(macs: [String] = []) -> ClientInfo {
        lock.lock()
        let t = throughputHistoryLocked()
        let info = ClientInfo(
            id: id.uuidString,
            role: role.rawValue,
            name: name,
            fd: fd,
            connectedAt: ISO8601DateFormatter().string(from: connectedAt),
            queuedBytes: queuedBytes,
            droppedPackets: droppedPackets,
            sentPackets: sentPackets,
            sentBytes: sentBytes,
            receivedPackets: receivedPackets,
            receivedBytes: receivedBytes,
            rxBps1m: t.lastMinuteRxBps,
            txBps1m: t.lastMinuteTxBps,
            rxPps1m: t.lastMinuteRxPps,
            txPps1m: t.lastMinuteTxPps,
            throughputHistory1m: t.history,
            macs: macs
        )
        lock.unlock()
        return info
    }
}

public struct ClientInfo: Codable, Sendable {
    public var id: String
    public var role: String
    public var name: String
    public var fd: Int32
    public var connectedAt: String
    public var queuedBytes: Int
    public var droppedPackets: UInt64
    public var sentPackets: UInt64
    public var sentBytes: UInt64
    public var receivedPackets: UInt64
    public var receivedBytes: UInt64
    public var rxBps1m: UInt64
    public var txBps1m: UInt64
    public var rxPps1m: UInt64
    public var txPps1m: UInt64
    public var throughputHistory1m: [ThroughputPoint]
    public var macs: [String]
}
