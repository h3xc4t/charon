/// How to open a file.
public struct OpenOptions: OptionSet, Sendable {
    public let rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    public static let read = OpenOptions(rawValue: 1)
    public static let write = OpenOptions(rawValue: 2)
    /// Create the file if it does not exist. Needs `write`.
    public static let create = OpenOptions(rawValue: 4)
    /// Empty the file. Needs `write`.
    public static let truncate = OpenOptions(rawValue: 8)
    /// Fail if the file exists. Needs `create`.
    public static let exclusive = OpenOptions(rawValue: 16)
    /// Go around the system's cache, which demands aligned offsets and sizes.
    public static let direct = OpenOptions(rawValue: 1 << 5)
    /// The file will be read from start to end.
    public static let sequential = OpenOptions(rawValue: 1 << 6)
    /// The file will be read in no order.
    public static let random = OpenOptions(rawValue: 1 << 7)
    /// Fail if the path leaves the file system where it starts.
    public static let sameFileSystem = OpenOptions(rawValue: 1 << 8)
    /// Fail if the path goes through a link that the system makes up, such as those in /proc.
    public static let noMagicLinks = OpenOptions(rawValue: 1 << 9)
    /// Fail if any part of the path is a symbolic link.
    public static let noSymlinks = OpenOptions(rawValue: 1 << 10)
    /// Fail if the path leaves the directory where it starts.
    public static let beneath = OpenOptions(rawValue: 1 << 11)
    /// Treat the directory where the path starts as the root directory.
    public static let inRoot = OpenOptions(rawValue: 1 << 12)
}

/// A part of a file. A count of 0 means up to the end.
public struct ByteRange: Hashable, Sendable {
    public var offset: UInt64
    public var count: UInt64

    public init(offset: UInt64 = 0, count: UInt64 = 0) {
        self.offset = offset
        self.count = count
    }

    public static let all = ByteRange()
}

/// Steps of `File.syncRange`.
public struct SyncSteps: OptionSet, Sendable {
    public let rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    public static let waitBefore = SyncSteps(rawValue: 1)
    public static let write = SyncSteps(rawValue: 2)
    public static let waitAfter = SyncSteps(rawValue: 4)
}

/// What to do with the space of a range.
public enum Allocation: UInt32, Sendable {
    /// Reserve space, and make the file longer if the range ends after it.
    case reserve = 0
    /// Reserve space and keep the file's length.
    case reserveKeepingSize = 1
    /// Release the space, which then reads as zeros.
    case punchHole = 2
    /// Make the range read as zeros.
    case zero = 3
}

/// How a range will be used.
public enum Advice: UInt32, Sendable {
    case normal = 0
    case random = 1
    case sequential = 2
    case willNeed = 3
    case dontNeed = 4
    case noReuse = 5
}

/// Whether an attribute may or must exist.
public enum AttributeMode: UInt32, Sendable {
    case set = 0
    case create = 1
    case replace = 2
}

/// An open file or directory. It keeps its engine alive, and the end of the last reference closes it.
public final class File: Sendable {
    let engine: Engine
    let number: UInt64

    init(_ engine: Engine, _ number: UInt64) {
        self.engine = engine
        self.number = number
    }

    deinit {
        // No operation runs, because each one holds the file. It fails if `close` was called.
        try? engine.native.close(number)
    }

    /// Closes the file, and throws errors that the system reports only then. `busy` means that an
    /// operation still uses it.
    public func close() async throws(CharonError) {
        try await run { native, number, tag throws(CharonError) in
            try native.startClose(number, tag: tag)
        }
    }

    /// A path that starts at this directory.
    public func at(_ path: String) -> At {
        At(directory: self, path: path)
    }

    @discardableResult
    func run(
        _ submit: @Sendable (Native, UInt64, UInt64) throws(CharonError) -> UInt64
    ) async throws(CharonError) -> Completion {
        try await engine.run { [engine, number] tag throws(CharonError) in
            try submit(engine.native, number, tag)
        }
    }

    /// Reads up to `count` bytes. No bytes mean the end of the file.
    ///
    /// Without an offset this uses the file's own position, which Windows refuses for a file that
    /// has offsets.
    public func read(_ count: Int, at offset: UInt64? = nil) async throws(CharonError) -> [UInt8] {
        guard count >= 0, offset != currentPosition else { throw CharonError(.invalidInput) }
        return try await engine.run { [engine, number] tag throws(CharonError) in
            try engine.native.read(number, offset ?? currentPosition, count, tag: tag)
        }.data
    }

    /// Writes a copy of `data`. Returns the number of bytes written, maybe fewer.
    public func write(_ data: [UInt8], at offset: UInt64? = nil) async throws(CharonError) -> Int {
        guard offset != currentPosition else { throw CharonError(.invalidInput) }
        let ended = try await engine.run { [engine, number] tag throws(CharonError) in
            try engine.native.write(number, offset ?? currentPosition, data, tag: tag)
        }
        return Int(ended.transferred)
    }

    /// Reads into parts of these sizes, filled from first to last. There are 1 to 16 of them, none
    /// of them 0. The parts after the end of the file are empty.
    public func readVectored(
        _ counts: [Int], at offset: UInt64? = nil
    ) async throws(CharonError) -> [[UInt8]] {
        guard counts.allSatisfy({ $0 >= 0 }), offset != currentPosition else {
            throw CharonError(.invalidInput)
        }
        return try await engine.run { [engine, number] tag throws(CharonError) in
            try engine.native.readVectored(number, offset ?? currentPosition, counts, tag: tag)
        }.parts
    }

    /// Writes a copy of 1 to 16 parts, none of them empty, from first to last. Returns the number of
    /// bytes written, maybe fewer.
    public func writeVectored(
        _ parts: [[UInt8]], at offset: UInt64? = nil
    ) async throws(CharonError) -> Int {
        guard offset != currentPosition else { throw CharonError(.invalidInput) }
        let ended = try await engine.run { [engine, number] tag throws(CharonError) in
            try engine.native.writeVectored(number, offset ?? currentPosition, parts, tag: tag)
        }
        return Int(ended.transferred)
    }

    /// Copies up to `count` bytes from another file of the same engine inside the system. Returns
    /// how many; 0 is the end of that file. Linux and FreeBSD only.
    public func copyRange(
        _ count: UInt32, from source: File, at sourceOffset: UInt64? = nil, to offset: UInt64? = nil
    ) async throws(CharonError) -> Int {
        guard source.engine === engine, offset != currentPosition, sourceOffset != currentPosition
        else { throw CharonError(.invalidInput) }
        let ended = try await engine.run { [engine, number] tag throws(CharonError) in
            try engine.native.copyRange(
                source.number, sourceOffset ?? currentPosition, to: number,
                offset ?? currentPosition, count, tag: tag)
        }
        return Int(ended.transferred)
    }

    /// Moves up to `count` bytes from another file of the same engine inside the system. Returns how
    /// many; 0 is the end of the input. One of the two is a pipe, which has no offset. It waits while
    /// the input is empty or the output is full. Linux only.
    public func splice(
        _ count: UInt32, from source: File, at sourceOffset: UInt64? = nil, to offset: UInt64? = nil
    ) async throws(CharonError) -> Int {
        guard source.engine === engine, offset != currentPosition, sourceOffset != currentPosition
        else { throw CharonError(.invalidInput) }
        let ended = try await engine.run { [engine, number] tag throws(CharonError) in
            try engine.native.splice(
                source.number, sourceOffset ?? currentPosition, to: number,
                offset ?? currentPosition, count, tag: tag)
        }
        return Int(ended.transferred)
    }

    /// Moves up to `count` bytes from another file of the same engine, by the best way that the
    /// system has. Each of the two is a file, a pipe, a stream socket or a device. If the system
    /// cannot move the bytes itself, they go through a buffer of the engine, at most 16 KiB of them
    /// at a time. A file needs an offset and must not be open for direct I/O. A pipe, a socket or a
    /// device has no offset. Returns how many were moved; 0 is the end of the input. If it is
    /// canceled or fails, bytes that it took from a pipe, a socket or a device can be lost.
    public func transfer(
        _ count: UInt32, from source: File, at sourceOffset: UInt64? = nil, to offset: UInt64? = nil
    ) async throws(CharonError) -> Int {
        guard source.engine === engine, offset != currentPosition, sourceOffset != currentPosition
        else { throw CharonError(.invalidInput) }
        let ended = try await engine.run { [engine, number] tag throws(CharonError) in
            try engine.native.transfer(
                source.number, sourceOffset ?? currentPosition, to: number,
                offset ?? currentPosition, count, tag: tag)
        }
        return Int(ended.transferred)
    }

    /// Copies up to `count` bytes from one pipe to this one. They stay in the first. Otherwise it is
    /// like `splice`.
    public func tee(_ count: UInt32, from source: File) async throws(CharonError) -> Int {
        guard source.engine === engine else { throw CharonError(.invalidInput) }
        let ended = try await engine.run { [engine, number] tag throws(CharonError) in
            try engine.native.tee(source.number, to: number, count, tag: tag)
        }
        return Int(ended.transferred)
    }

    /// What a file that was opened with `direct` needs. The library aligns the memory itself.
    public struct Alignment: Sendable, Hashable {
        /// Divides each offset.
        public let offset: UInt64
        /// Divides the size of each part.
        public let count: UInt64
        /// The most bytes of one operation, or nil for no limit.
        public let maxCount: UInt64?
    }

    /// What direct I/O on the file needs, or nil if it was opened without `direct`.
    public func directAlignment() throws(CharonError) -> Alignment? {
        let found = try engine.native.directAlignment(number)
        guard found.offset != 0 else { return nil }
        return Alignment(
            offset: found.offset, count: found.len,
            maxCount: found.max_len == 0 ? nil : found.max_len)
    }

    /// Writes the file through to storage. With `dataOnly`, metadata that reading the data does not
    /// need may stay behind.
    public func sync(dataOnly: Bool = false) async throws(CharonError) {
        try await run { native, number, tag throws(CharonError) in
            try native.sync(number, dataOnly: dataOnly, tag: tag)
        }
    }

    /// Writes a range to storage. It covers no metadata, so the data may not survive a power
    /// failure.
    public func syncRange(
        _ range: ByteRange = .all, _ steps: SyncSteps
    ) async throws(CharonError) {
        try await run { native, number, tag throws(CharonError) in
            try native.syncRange(number, range, steps.rawValue, tag: tag)
        }
    }

    /// Reserves, releases or zeroes the space of a range, whose count must not be 0.
    public func allocate(
        _ range: ByteRange, _ how: Allocation = .reserve
    ) async throws(CharonError) {
        try await run { native, number, tag throws(CharonError) in
            try native.allocate(number, range, how.rawValue, tag: tag)
        }
    }

    /// Sets the length. What is added reads as zeros.
    public func truncate(to count: UInt64) async throws(CharonError) {
        try await run { native, number, tag throws(CharonError) in
            try native.truncate(number, count, tag: tag)
        }
    }

    /// Tells the system how a range will be used.
    public func advise(_ advice: Advice, _ range: ByteRange = .all) async throws(CharonError) {
        try await run { native, number, tag throws(CharonError) in
            try native.advise(number, range, advice.rawValue, tag: tag)
        }
    }

    /// Locks a range until `unlock` or until the file is closed. Without `wait` it throws
    /// `wouldBlock` if another holds the lock.
    public func lock(
        _ range: ByteRange = .all, shared: Bool = false, wait: Bool = true
    ) async throws(CharonError) {
        try await run { native, number, tag throws(CharonError) in
            try native.lock(number, range, (shared ? 1 : 0) | (wait ? 0 : 2), tag: tag)
        }
    }

    /// Releases a lock, given as for `lock`.
    public func unlock(_ range: ByteRange = .all) async throws(CharonError) {
        try await run { native, number, tag throws(CharonError) in
            try native.unlock(number, range, tag: tag)
        }
    }

    /// Reads an extended attribute of up to `count` bytes.
    public func attribute(_ name: String, count: Int) async throws(CharonError) -> [UInt8] {
        guard count >= 0 else { throw CharonError(.invalidInput) }
        return try await run { native, number, tag throws(CharonError) in
            try native.attribute(number, "", name, count, tag: tag)
        }.data
    }

    /// Writes an extended attribute.
    public func setAttribute(
        _ name: String, _ value: [UInt8], _ mode: AttributeMode = .set
    ) async throws(CharonError) {
        try await run { native, number, tag throws(CharonError) in
            try native.setAttribute(number, "", name, value, mode.rawValue, tag: tag)
        }
    }
}
