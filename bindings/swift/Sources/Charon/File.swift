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
}

/// An open file. It keeps its engine alive, and the end of the last reference closes it.
public final class File: Sendable {
    private let engine: Engine
    private let number: UInt64

    fileprivate init(_ engine: Engine, _ number: UInt64) {
        self.engine = engine
        self.number = number
    }

    deinit {
        // No operation runs, because each one holds the file. It fails if `close` was called.
        try? engine.native.close(number)
    }

    /// Closes the file. `busy` means that an operation still uses it.
    public func close() throws(CharonError) {
        try engine.native.close(number)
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
}

extension Engine {
    /// Opens a file. The calling thread waits for the system to do so.
    public func open(_ path: String, _ options: OpenOptions = .read) throws(CharonError) -> File {
        File(self, try native.open(path, options.rawValue))
    }
}
