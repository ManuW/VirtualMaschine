import Foundation

public enum MACAddress {
    public static func string(from bytes: Data) -> String {
        bytes.map { String(format: "%02x", $0) }.joined(separator: ":")
    }

    public static func string(from bytes: [UInt8]) -> String {
        bytes.map { String(format: "%02x", $0) }.joined(separator: ":")
    }

    public static func isMulticast(_ bytes: Data) -> Bool {
        guard let first = bytes.first else { return true }
        return (first & 0x01) != 0
    }

    public static func isLocallyAdministered(_ bytes: Data) -> Bool {
        guard let first = bytes.first else { return false }
        return (first & 0x02) != 0
    }
}

public enum EthernetFrame {
    public static func destinationMAC(_ frame: Data) -> Data? {
        guard frame.count >= 14 else { return nil }
        return frame.prefix(6)
    }

    public static func sourceMAC(_ frame: Data) -> Data? {
        guard frame.count >= 14 else { return nil }
        return frame.dropFirst(6).prefix(6)
    }

    public static func etherType(_ frame: Data) -> UInt16? {
        guard frame.count >= 14 else { return nil }
        return UInt16(frame[12]) << 8 | UInt16(frame[13])
    }
}
