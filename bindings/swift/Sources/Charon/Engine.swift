import Foundation
import Synchronization

/// An engine on a thread of its own. Any task may use it.
///
/// Cancelling a task cancels its operation, and the call returns once that has ended. The end of
/// the last reference cancels what runs; `close` also waits for it.
public final class Engine: Sendable {
    let native: Native
    let pending = Pending()

    /// - Parameters:
    ///   - capacity: The most operations that run at once, and the most open files.
    ///   - workers: The number of threads for calls that block.
    public convenience init(capacity: UInt32 = 256, workers: UInt32 = 4) throws(CharonError) {
        try self.init(Config(capacity: capacity, workers: workers))
    }

    public init(_ config: Config) throws(CharonError) {
        native = try Native(config)
        // The thread must not hold the engine itself, or it would never end.
        let thread = Thread { [native, pending] in
            while let completion = try? native.wait() {
                pending.finish(completion)
            }
            pending.end()
        }
        thread.name = "charon-swift"
        thread.start()
    }

    deinit {
        // It fails only if the engine has ended.
        try? native.shutdown()
    }

    /// Whether this engine can run an operation of charon, such as "Read".
    public func supports(_ operation: String) throws(CharonError) -> Bool {
        try native.supports(operation)
    }

    /// Returns after `duration`. A negative one is zero.
    public func sleep(for duration: Duration) async throws(CharonError) {
        let nanoseconds = Engine.nanoseconds(duration)
        _ = try await run { [native] tag throws(CharonError) in
            try native.sleep(nanoseconds, tag: tag)
        }
    }

    static func nanoseconds(_ duration: Duration) -> UInt64 {
        let (seconds, attoseconds) = duration.components
        let (whole, tooLong) = UInt64(max(seconds, 0)).multipliedReportingOverflow(
            by: 1_000_000_000)
        let (sum, over) = whole.addingReportingOverflow(UInt64(max(attoseconds, 0) / 1_000_000_000))
        // The largest number would mean no limit.
        return tooLong || over ? UInt64.max - 1 : sum
    }

    /// Cancels what runs, waits for that, and closes the files. A second call does nothing.
    public func close() async {
        try? native.shutdown()
        await pending.waitForEnd()
    }

    func run(
        _ submit: @Sendable (UInt64) throws(CharonError) -> UInt64
    ) async throws(CharonError) -> Completion {
        let ended = try await end(submit)
        guard ended.outcome == Outcome.completed else { throw CharonError(ended) }
        return ended
    }

    /// Runs an operation and returns its completion, whatever its outcome.
    func end(
        _ submit: @Sendable (UInt64) throws(CharonError) -> UInt64
    ) async throws(CharonError) -> Completion {
        let step = Step.current(of: self)
        if let step, !step.claim() { throw CharonError(.invalidInput) }
        let tag = pending.add()
        let completion = await withTaskCancellationHandler {
            await withCheckedContinuation { waiter in
                pending.wait(tag, waiter)
                do throws(CharonError) {
                    if let step {
                        try step.collect(tag, submit)
                        return
                    }
                    let operation = try submit(tag)
                    if pending.started(tag, operation) {
                        try? native.cancel(operation)
                    }
                } catch {
                    pending.refuse(tag, error)
                }
            }
        } onCancel: {
            if let operation = pending.cancel(tag) {
                // It fails if the operation has ended: its completion is on its way.
                try? native.cancel(operation)
            }
        }
        return try completion.get()
    }
}

/// The operations of one engine that have not ended, by tag.
final class Pending: Sendable {
    typealias Waiter = CheckedContinuation<Result<Completion, CharonError>, Never>

    private struct Entry {
        var waiter: Waiter?
        var operation: UInt64?
        var canceled = false
        var items: Items?
    }

    private struct State {
        var next: UInt64 = 0
        var entries: [UInt64: Entry] = [:]
        var ended = false
        var closing: [CheckedContinuation<Void, Never>] = []
    }

    private let state = Mutex(State())

    func add(_ items: Items? = nil) -> UInt64 {
        state.withLock { state in
            state.next += 1
            state.entries[state.next] = Entry(items: items)
            return state.next
        }
    }

    func wait(_ tag: UInt64, _ waiter: Waiter) {
        let known = state.withLock { state in
            state.entries[tag]?.waiter = waiter
            return state.entries[tag] != nil
        }
        // The engine ended since `add`.
        if !known { waiter.resume(returning: .failure(CharonError(.closed))) }
    }

    /// Notes the number of an accepted operation. True if the task was canceled before.
    func started(_ tag: UInt64, _ operation: UInt64) -> Bool {
        state.withLock { state in
            // There is no entry if it has ended already.
            state.entries[tag]?.operation = operation
            return state.entries[tag]?.canceled ?? false
        }
    }

    /// Notes that the task was canceled. Returns the operation to cancel, if it was accepted.
    func cancel(_ tag: UInt64) -> UInt64? {
        state.withLock { state in
            state.entries[tag]?.canceled = true
            return state.entries[tag]?.operation
        }
    }

    func finish(_ completion: Completion) {
        let entry = state.withLock { state in
            completion.more
                ? state.entries[completion.tag] : state.entries.removeValue(forKey: completion.tag)
        }
        entry?.items?.give(completion)
        entry?.waiter?.resume(returning: .success(completion))
    }

    func refuse(_ tag: UInt64, _ error: CharonError) {
        let entry = state.withLock { $0.entries.removeValue(forKey: tag) }
        entry?.waiter?.resume(returning: .failure(error))
    }

    /// No completion comes any more. Whoever still waits must not wait for ever.
    func end() {
        let (left, closing) = state.withLock { state in
            state.ended = true
            defer { (state.entries, state.closing) = ([:], []) }
            return (Array(state.entries.values), state.closing)
        }
        for entry in left {
            entry.items?.close()
            entry.waiter?.resume(returning: .failure(CharonError(.closed)))
        }
        for waiter in closing { waiter.resume() }
    }

    func waitForEnd() async {
        await withCheckedContinuation { waiter in
            let ended = state.withLock { state in
                if !state.ended { state.closing.append(waiter) }
                return state.ended
            }
            if ended { waiter.resume() }
        }
    }
}
