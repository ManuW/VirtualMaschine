import Foundation

/// Lets one message per key through every `interval` seconds, for logging.
public final class RateLimiter: @unchecked Sendable {
    private let lock = NSLock()
    private let interval: TimeInterval
    private var state: [String: (last: Date, suppressed: Int)] = [:]

    public init(interval: TimeInterval = 10) {
        self.interval = interval
    }

    /// Returns the number of messages suppressed since the last one let through,
    /// or nil if this one should be suppressed too.
    public func admit(_ key: String, now: Date = Date()) -> Int? {
        lock.lock()
        defer { lock.unlock() }
        if let entry = state[key], now.timeIntervalSince(entry.last) < interval {
            state[key] = (entry.last, entry.suppressed + 1)
            return nil
        }
        let suppressed = state[key]?.suppressed ?? 0
        state[key] = (now, 0)
        return suppressed
    }
}
