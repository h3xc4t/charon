/// A number that operations wait on. It belongs to no engine: any thread may use it, and the
/// operations of several engines may wait on it.
public final class Word: Sendable {
    fileprivate let native: NativeWord

    /// Fails only for lack of memory.
    public init(_ value: UInt32) throws(CharonError) {
        native = try NativeWord(value)
    }

    /// The number. Changing it wakes nobody: call `Engine.wake(_:most:)` after it.
    public var value: UInt32 {
        get { native.load() }
        set { native.store(newValue) }
    }

    /// Adds in one step, and returns what the number was before. After the largest one comes 0.
    @discardableResult public func add(_ number: UInt32) -> UInt32 {
        native.add(number)
    }
}

extension Engine {
    /// Waits until `wake(_:most:)` wakes the operation. Look at the word again afterwards. It fails
    /// with `wouldBlock` if the word is not `expected`, so a change just before is not missed.
    ///
    /// Without io_uring this needs the quirk `poolMayWait`. Then each wait occupies a worker, a
    /// cancellation cannot end it once it runs, and `close` waits until it is woken.
    public func wait(for word: Word, while expected: UInt32) async throws(CharonError) {
        _ = try await run { [native] tag throws(CharonError) in
            try native.wordWait(word.native, expected, tag: tag)
        }
    }

    /// Wakes up to `most` waits for the word, the oldest first, and returns how many it woke.
    @discardableResult
    public func wake(_ word: Word, most: UInt32 = 1) async throws(CharonError) -> UInt32 {
        let ended = try await run { [native] tag throws(CharonError) in
            try native.wordWake(word.native, most, tag: tag)
        }
        return UInt32(truncatingIfNeeded: ended.value)
    }

    /// Creates a server end of a named pipe, whose name starts with `\\.\pipe\`. The options are
    /// `read`, `write` or both, and `exclusive` to fail if the pipe exists. Each server end serves
    /// one client at a time: `File.connectPipe()` waits for one, and `File.disconnectPipe()` ends it.
    /// Clients of other computers are refused, but every user of this one can read. Windows only.
    public func pipeServer(
        _ name: String, _ options: OpenOptions = [.read, .write]
    ) throws(CharonError) -> File {
        File(self, try native.pipeServer(name, options.rawValue))
    }
}

extension File {
    /// Waits until a client opens the pipe of this server end. Windows only.
    public func connectPipe() async throws(CharonError) {
        try await run { native, number, tag throws(CharonError) in
            try native.pipeConnect(number, tag: tag)
        }
    }

    /// Disconnects the client of this server end. What it did not read is lost. Windows only.
    public func disconnectPipe() async throws(CharonError) {
        try await run { native, number, tag throws(CharonError) in
            try native.pipeDisconnect(number, tag: tag)
        }
    }
}
