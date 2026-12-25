import Synchronization

/// One operation that gives many items, in the order in which they arrived.
///
/// A task that takes no items stops the operation for a while, so few wait in memory. `end`, and the
/// end of the last reference, stop it for good. Items that nobody took are then lost, and sockets
/// among them are closed.
///
/// Cancelling a task that waits for an item also cancels the operation. The sequence still gives what
/// has arrived, and then throws `canceled`.
public final class OperationStream<Element: Sendable>: AsyncSequence, Sendable {
    public struct AsyncIterator: AsyncIteratorProtocol, Sendable {
        let stream: OperationStream

        public func next() async throws(CharonError) -> Element? {
            guard let completion = try await stream.items.next() else { return nil }
            return stream.element(stream.items.file.engine, completion)
        }

        public func next(isolation: isolated (any Actor)?) async throws(CharonError) -> Element? {
            try await next()
        }
    }

    private let items: Items
    private let element: @Sendable (Engine, Completion) -> Element

    init(
        _ file: File, _ submit: (Native, UInt64, UInt64) throws(CharonError) -> UInt64,
        _ element: @escaping @Sendable (Engine, Completion) -> Element
    ) throws(CharonError) {
        // A stream has no place in a chain, and must not start beside it.
        if Step.current(of: file.engine) != nil { throw CharonError(.unsupported) }
        items = Items(file)
        self.element = element
        let pending = file.engine.pending
        // Before the submission, because the first item may come before it returns.
        let tag = pending.add(items)
        do throws(CharonError) {
            items.started(try submit(file.engine.native, file.number, tag))
        } catch {
            pending.refuse(tag, error)
            throw error
        }
    }

    deinit {
        items.abandon()
    }

    public func makeAsyncIterator() -> AsyncIterator {
        AsyncIterator(stream: self)
    }

    /// Stops the operation and waits for that, so that the file or socket can be closed.
    public func end() async {
        items.abandon()
        await items.waitForEnd()
    }
}

/// What a stream gave and nobody has taken. The engine's thread fills it.
///
/// It keeps the file open until the operation has ended.
final class Items: Sendable {
    /// How many items wait before the engine stops the stream.
    static let window: UInt32 = 16

    private typealias Waiter = CheckedContinuation<Void, Never>

    private struct State {
        var waiting: [Completion] = []
        var operation: UInt64?
        var taken: UInt32 = 0
        var abandoned = false
        /// The last completion came, or the engine ended.
        var ended = false
        var waiters: [Waiter] = []
    }

    let file: File
    private let state = Mutex(State())

    init(_ file: File) {
        self.file = file
    }

    func started(_ operation: UInt64) {
        state.withLock { $0.operation = operation }
    }

    func give(_ completion: Completion) {
        let (dropped, waiters) = state.withLock { state -> (Bool, [Waiter]) in
            if !state.abandoned { state.waiting.append(completion) }
            state.ended = !completion.more
            // Who waits for the end of an abandoned stream has no use for an item.
            guard !state.abandoned || state.ended else { return (true, []) }
            defer { state.waiters = [] }
            return (state.abandoned, state.waiters)
        }
        if dropped { drop(completion) }
        for waiter in waiters { waiter.resume() }
    }

    /// No completion comes any more, because the engine ended.
    func close() {
        let waiters = state.withLock { state in
            state.ended = true
            defer { state.waiters = [] }
            return state.waiters
        }
        for waiter in waiters { waiter.resume() }
    }

    private func drop(_ completion: Completion) {
        // It fails only if the engine has ended, and the socket with it.
        if completion.hasFile { try? file.engine.native.close(completion.value) }
    }

    /// Waits for an item. Nil is the end, after an error too.
    func next() async throws(CharonError) -> Completion? {
        while true {
            let (item, ended, credit) = state.withLock { state in
                guard !state.waiting.isEmpty else {
                    return (nil as Completion?, state.ended, nil as UInt64?)
                }
                let item = state.waiting.removeFirst()
                state.taken += item.more ? 1 : 0
                guard state.taken == Self.window / 2 else { return (item, false, nil) }
                state.taken = 0
                return (item, false, state.operation)
            }
            if let credit {
                // It fails if the stream has ended, and then it needs none.
                try? file.engine.native.streamCredit(credit, Self.window / 2)
            }
            if let item {
                if item.more { return item }
                guard item.outcome == Outcome.completed else { throw CharonError(item) }
                return nil
            }
            if ended { return nil }
            await withTaskCancellationHandler {
                await arrival { !$0.waiting.isEmpty || $0.ended }
            } onCancel: {
                cancel()
            }
        }
    }

    private func arrival(_ arrived: @Sendable (borrowing State) -> Bool) async {
        await withCheckedContinuation { waiter in
            let now = state.withLock { state in
                let now = arrived(state)
                if !now { state.waiters.append(waiter) }
                return now
            }
            if now { waiter.resume() }
        }
    }

    func waitForEnd() async {
        await arrival { $0.ended }
    }

    private func cancel() {
        guard let operation = state.withLock({ $0.operation }) else { return }
        // It fails if the stream has ended.
        try? file.engine.native.cancel(operation)
    }

    /// Ends the stream and drops its items, also those that still come.
    func abandon() {
        let (dropped, ended) = state.withLock { state in
            state.abandoned = true
            defer { state.waiting = [] }
            return (state.waiting, state.ended)
        }
        for item in dropped { drop(item) }
        if !ended { cancel() }
    }
}

extension Socket {
    /// Takes connections with one operation. It throws `busy` once no further file fits into the
    /// engine.
    public func acceptStream() throws(CharonError) -> OperationStream<Socket> {
        try OperationStream(file) { native, number, tag throws(CharonError) in
            try native.acceptStream(number, Items.window, tag: tag)
        } _: {
            Socket(File($0, $1.value))
        }
    }

    /// Receives with one operation until the peer ends. Each item has bytes, or one datagram. It needs
    /// `Config.streamBuffers`.
    public func receiveStream() throws(CharonError) -> OperationStream<[UInt8]> {
        try OperationStream(file) { native, number, tag throws(CharonError) in
            try native.receiveStream(number, Items.window, tag: tag)
        } _: {
            $1.data
        }
    }
}

extension File {
    /// Reads a pipe or a device with one operation until its end. It needs `Config.streamBuffers`.
    public func readStream() throws(CharonError) -> OperationStream<[UInt8]> {
        try OperationStream(self) { native, number, tag throws(CharonError) in
            try native.readStream(number, Items.window, tag: tag)
        } _: {
            $1.data
        }
    }
}
