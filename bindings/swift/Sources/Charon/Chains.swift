import Synchronization

extension Engine {
    /// Runs operations one after another, and returns what each step returns.
    ///
    ///     let (written, _) = try await engine.chain(
    ///         { try await file.write(data, at: 0) },
    ///         { try await file.sync() })
    ///
    /// Each step starts one operation of this engine. The operations start once all steps have called
    /// theirs. Each starts once the one before it has completed in full. If one fails, is canceled or
    /// moves less than asked, the later ones fail with the kind `canceled` and have no effect. If a
    /// step starts none, or the engine refuses one, nothing starts. This throws the first error, after
    /// all steps have ended.
    ///
    /// A chain has up to 64 operations on open files, sockets, devices, memory and words, or on paths.
    /// What opens, closes or passes a file cannot be in it, nor streams, processes and computing.
    public func chain<each Value: Sendable>(
        _ steps: repeat @escaping @Sendable () async throws -> each Value
    ) async throws -> (repeat each Value) {
        let chain = try Chain(self)
        return try await withTaskCancellationHandler {
            let tasks = (repeat await chain.begin(each steps))
            chain.submit()
            // All end before this throws.
            let results = (repeat await (each tasks).result)
            if let failure = chain.failure { throw failure }
            return (repeat try (each results).get())
        } onCancel: {
            chain.cancel()
        }
    }

    /// Cancels the operation before it in a chain of two, unless that ends within the time. This one
    /// returns if the time ran out, and fails with the kind `canceled` if not.
    ///
    /// Only io_uring can do this, and not for each operation: `File.sync` is one that it refuses.
    public func deadline(after duration: Duration) async throws(CharonError) {
        let nanoseconds = Engine.nanoseconds(duration)
        _ = try await run { [native] tag throws(CharonError) in
            try native.deadline(nanoseconds, tag: tag)
        }
    }
}

/// The operations that one call of `Engine.chain` collects.
final class Chain: Sendable {
    private struct State {
        var tags: [UInt64] = []
        var cancels: [@Sendable () -> Void] = []
        var canceled = false
        var failure: (any Error)?
    }

    let engine: Engine
    let steps: Native
    private let state = Mutex(State())

    init(_ engine: Engine) throws(CharonError) {
        self.engine = engine
        steps = try Native(chain: ())
    }

    /// Why a step did not start an operation.
    var failure: (any Error)? { state.withLock { $0.failure } }

    func collected(_ tag: UInt64) { state.withLock { $0.tags.append(tag) } }

    /// Runs a step until its operation is collected or it ends.
    func begin<Value: Sendable>(
        _ body: @escaping @Sendable () async throws -> Value
    ) async -> Task<Value, any Error> {
        if failure != nil { return Task { throw CharonError(.canceled) } }
        let step = Step(self)
        let task = Task {
            defer { step.signal() }
            return try await Step.$current.withValue(step) { try await body() }
        }
        let canceled = state.withLock { state in
            state.cancels.append { task.cancel() }
            return state.canceled
        }
        if canceled { task.cancel() }
        await step.wait()
        if !step.isCollected {
            var failure: any Error = CharonError(.invalidInput)
            if case .failure(let error) = await task.result { failure = error }
            state.withLock { $0.failure = failure }
        }
        return task
    }

    /// Starts what was collected, or ends it with the refusal.
    func submit() {
        let tags = state.withLock { $0.tags }
        do throws(CharonError) {
            if failure != nil { throw CharonError(.canceled) }
            let numbers = try engine.native.submit(steps, count: tags.count)
            for (tag, number) in zip(tags, numbers) where engine.pending.started(tag, number) {
                try? engine.native.cancel(number)
            }
        } catch {
            for tag in tags { engine.pending.refuse(tag, error) }
        }
    }

    func cancel() {
        let cancels = state.withLock { state in
            state.canceled = true
            return state.cancels
        }
        for cancel in cancels { cancel() }
    }
}

/// One step of a chain.
final class Step: Sendable {
    private struct State {
        var claimed = false
        var collected = false
        var signaled = false
        var waiter: CheckedContinuation<Void, Never>?
    }

    @TaskLocal static var current: Step?

    private let chain: Chain
    private let state = Mutex(State())

    init(_ chain: Chain) { self.chain = chain }

    /// The step that this task runs, if its chain is of the engine.
    static func current(of engine: Engine) -> Step? {
        current?.chain.engine === engine ? current : nil
    }

    var isCollected: Bool { state.withLock { $0.collected } }

    /// False if the step has started an operation before.
    func claim() -> Bool {
        state.withLock { state in
            defer { state.claimed = true }
            return !state.claimed
        }
    }

    func collect(
        _ tag: UInt64, _ submit: @Sendable (UInt64) throws(CharonError) -> UInt64
    ) throws(CharonError) {
        let submitted = Native.$chain.withValue(chain.steps) {
            Result { () throws(CharonError) in try submit(tag) }
        }
        _ = try submitted.get()
        chain.collected(tag)
        state.withLock { $0.collected = true }
        signal()
    }

    func signal() {
        let waiter = state.withLock { state in
            state.signaled = true
            defer { state.waiter = nil }
            return state.waiter
        }
        waiter?.resume()
    }

    func wait() async {
        await withCheckedContinuation { waiter in
            let signaled = state.withLock { state in
                if !state.signaled { state.waiter = waiter }
                return state.signaled
            }
            if signaled { waiter.resume() }
        }
    }
}
