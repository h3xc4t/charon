/// A signal that `Engine.waitSignal` took.
public struct ReceivedSignal: Sendable, Equatable {
    public enum Name: Sendable, Equatable {
        case standard(Signal)
        /// A real-time signal, from 0.
        case realTime(UInt8)
    }

    public struct Origin: Sendable, Equatable {
        /// The system's own `si_code`.
        public let code: Int32
        /// The process that sent it, or 0 if `code` names none.
        public let sender: UInt32
        public let senderUser: UInt32
        /// The value sent with it, as an integer.
        public let value: Int32
        /// The same value, as a pointer.
        public let pointer: UInt64
    }

    public let signal: Name
    /// `nil` where the system does not tell it, as on macOS.
    public let origin: Origin?
}

/// Keeps signals for `Engine.waitSignal`, so that they no longer do what they usually do. `realTime`
/// has numbers from 0. `Signal.kill` is refused.
///
/// This blocks them on this thread and on those that it starts later. A signal still ends the process
/// if any other thread does not block it. So call this first in the main thread, before any task or
/// engine starts.
///
/// On Linux an asynchronous `main` does not work: while it waits, Swift unblocks every signal on the
/// main thread. Use a synchronous one that starts a detached task and waits for a semaphore. Nothing
/// can run on the main actor then.
public func blockSignals(_ signals: [Signal], realTime: [UInt8] = []) throws(CharonError) {
    try blockSignals(numbers: numbers(signals, realTime))
}

extension Engine {
    /// Waits for one of these signals, and takes it. `blockSignals` must have named them before the
    /// engine started.
    ///
    /// One call takes one signal. A signal that came earlier is still there, but one that came several
    /// times counts once, except for a real-time signal. macOS needs the quirk `signalWaitMayBlock`.
    public func waitSignal(
        _ signals: [Signal], realTime: [UInt8] = []
    ) async throws(CharonError) -> ReceivedSignal {
        let numbers = numbers(signals, realTime)
        let ended = try await run { [native] tag throws(CharonError) in
            try native.waitSignal(numbers, tag: tag)
        }
        guard let signal = ended.signal else { throw CharonError(.other) }
        return signal
    }
}

private func numbers(_ signals: [Signal], _ realTime: [UInt8]) -> [UInt32] {
    signals.map(\.rawValue) + realTime.map { firstRealTimeSignal + UInt32($0) }
}
