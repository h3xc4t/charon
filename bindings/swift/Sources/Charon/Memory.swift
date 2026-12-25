import CCharon

/// How a granule will be used. macOS and the BSDs have only `willNeed`.
public enum MemoryAdvice: UInt32, Sendable {
    case willNeed = 1
    /// The granule then reads as zero.
    case dontNeed = 2
    case cold = 3
    case pageOut = 4
    case populateRead = 5
    case populateWrite = 6
    case hugePages = 7
    case noHugePages = 8
}

/// Address space that `Engine.reserve` reserved, in granules of one size.
///
/// A granule is a buffer that the engine keeps. While an operation uses it, others fail with `busy`.
/// The address space stays until the engine ends, and this keeps the engine alive.
public final class Memory: Sendable {
    let engine: Engine
    let number: UInt64

    init(_ engine: Engine, _ number: UInt64) {
        self.engine = engine
        self.number = number
    }

    @discardableResult
    private func run(
        _ submit: @Sendable (Native, UInt64, UInt64) throws(CharonError) -> UInt64
    ) async throws(CharonError) -> Completion {
        try await engine.run { [engine, number] tag throws(CharonError) in
            try submit(engine.native, number, tag)
        }
    }

    /// Puts memory behind granules that have nothing behind them. It reads as zero. Except on Linux
    /// and Windows this needs the quirk `lazyCommit`.
    public func commit(_ first: UInt32, count: UInt32 = 1) async throws(CharonError) {
        try await run { native, number, tag throws(CharonError) in
            try native.commit(number, first, count, tag: tag)
        }
    }

    /// Takes the memory of granules away. Their bytes are lost. Except on Linux and Windows this
    /// needs the quirk `decommitMayLoseGranules`.
    public func decommit(_ first: UInt32, count: UInt32 = 1) async throws(CharonError) {
        try await run { native, number, tag throws(CharonError) in
            try native.decommit(number, first, count, tag: tag)
        }
    }

    /// Maps a file into granules that were reserved for files.
    ///
    /// What is read into them changes the file, which is open to read and write. The offset is a
    /// multiple of the size of a page. Except on Linux this needs the quirk `mapMayLoseGranules`.
    public func map(
        _ file: File, at offset: UInt64, to first: UInt32, count: UInt32 = 1
    ) async throws(CharonError) {
        guard file.engine === engine else { throw CharonError(.invalidInput) }
        try await run { [file] native, number, tag throws(CharonError) in
            try native.map(number, first, count, file.number, offset, tag: tag)
        }
    }

    /// Takes a file out of granules. The quirk is that of `map`.
    public func unmap(_ first: UInt32, count: UInt32 = 1) async throws(CharonError) {
        try await run { native, number, tag throws(CharonError) in
            try native.unmap(number, first, count, tag: tag)
        }
    }

    /// Tells the system how a granule will be used.
    public func advise(_ granule: UInt32, _ advice: MemoryAdvice) async throws(CharonError) {
        try await run { native, number, tag throws(CharonError) in
            try native.adviseMemory(number, granule, advice.rawValue, tag: tag)
        }
    }

    /// Copies `data` to the start of a granule that has memory. Returns the number of bytes.
    @discardableResult
    public func write(_ data: [UInt8], to granule: UInt32) async throws(CharonError) -> Int {
        let ended = try await run { native, number, tag throws(CharonError) in
            try native.writeMemory(number, granule, data, tag: tag)
        }
        return Int(ended.transferred)
    }

    /// Copies the first `count` bytes of a granule that has memory.
    public func read(_ count: Int, from granule: UInt32) async throws(CharonError) -> [UInt8] {
        guard count >= 0 else { throw CharonError(.invalidInput) }
        return try await run { native, number, tag throws(CharonError) in
            try native.readMemory(number, granule, count, tag: tag)
        }.data
    }

    /// Reads from a file into a granule, at most until the end of the granule. Returns the number of
    /// bytes. 0 is the end of the file. The offset is that of `File.read`.
    public func read(
        _ file: File, at offset: UInt64? = nil, to granule: UInt32
    ) async throws(CharonError) -> Int {
        guard file.engine === engine, offset != currentPosition else {
            throw CharonError(.invalidInput)
        }
        let ended = try await run { [file] native, number, tag throws(CharonError) in
            try native.readToMemory(
                file.number, offset ?? currentPosition, number, granule, tag: tag)
        }
        return Int(ended.transferred)
    }

    /// Writes the first `count` bytes of a granule to a file. Returns how many, maybe fewer.
    public func write(
        _ count: Int, of granule: UInt32, to file: File, at offset: UInt64? = nil
    ) async throws(CharonError) -> Int {
        guard count >= 0, file.engine === engine, offset != currentPosition else {
            throw CharonError(.invalidInput)
        }
        let ended = try await run { [file] native, number, tag throws(CharonError) in
            try native.writeFromMemory(
                file.number, offset ?? currentPosition, number, granule, count, tag: tag)
        }
        return Int(ended.transferred)
    }
}

extension Engine {
    /// Reserves address space for `count` granules of `granule` bytes. It takes no memory yet.
    ///
    /// `granule` is a power of two and at least a page of the system. With `files` the granules are
    /// for `Memory.map`, and only the system reads and writes them: `Memory.read(_:from:)` and
    /// `write(_:to:)` refuse them. An engine has at most 16 reservations.
    public func reserve(
        granule: Int, count: UInt32, files: Bool = false
    ) throws(CharonError) -> Memory {
        guard granule >= 0 else { throw CharonError(.invalidInput) }
        let kind = files ? CHARON_RESERVE_FILES : CHARON_RESERVE_MEMORY
        return Memory(self, try native.reserve(granule, count, kind))
    }
}
