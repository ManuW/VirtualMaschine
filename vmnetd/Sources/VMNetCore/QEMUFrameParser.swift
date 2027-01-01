import Foundation

/// Incremental parser for QEMU's stream framing: 4-byte big-endian length + Ethernet frame.
public struct QEMUFrameParser: Sendable {
    /// Largest accepted frame: a 64 KiB payload plus the Ethernet header.
    public static let maxFrameLength = 65535 + 14

    public enum ParseError: Error, Equatable, CustomStringConvertible {
        case frameTooLarge(Int)

        public var description: String {
            switch self {
            case .frameTooLarge(let n): return "frame length \(n) exceeds \(QEMUFrameParser.maxFrameLength)"
            }
        }
    }

    private var buffer: [UInt8] = []
    private var offset = 0

    public init() {}

    public var bufferedByteCount: Int { buffer.count - offset }

    public mutating func append(_ bytes: some Sequence<UInt8>) {
        buffer.append(contentsOf: bytes)
    }

    /// Returns the next complete frame, or nil if more bytes are needed.
    /// After an error the stream is out of sync and the connection must be closed.
    public mutating func nextFrame() throws -> Data? {
        guard bufferedByteCount >= 4 else {
            compact()
            return nil
        }
        let length = buffer[offset..<offset + 4].reduce(0) { $0 << 8 | Int($1) }
        guard length <= Self.maxFrameLength else { throw ParseError.frameTooLarge(length) }
        guard bufferedByteCount >= 4 + length else {
            compact()
            return nil
        }
        let start = offset + 4
        let frame = Data(buffer[start..<start + length])
        offset = start + length
        return frame
    }

    // Consumed bytes are dropped once per read batch, not once per frame.
    private mutating func compact() {
        guard offset > 0 else { return }
        buffer.removeFirst(offset)
        offset = 0
    }
}
