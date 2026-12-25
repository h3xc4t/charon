import CCharon

/// The argument of a command.
public enum RawArgument: Sendable, Hashable {
    /// No argument.
    case none
    /// A number.
    case integer(Int32)
    /// The address of a copy of these bytes, which the command reads.
    case read([UInt8])
    /// The address of this many zero bytes, which the command writes.
    case write(count: Int)
    /// The address of a copy of these bytes, which the command reads and writes.
    case readWrite([UInt8])

    /// As the C functions take it.
    var parts: (kind: UInt32, value: Int32, memory: [UInt8]) {
        switch self {
        case .none: (UInt32(CHARON_ARGUMENT_NONE), 0, [])
        case .integer(let value): (UInt32(CHARON_ARGUMENT_INTEGER), value, [])
        case .read(let bytes): (UInt32(CHARON_ARGUMENT_READ), 0, bytes)
        case .write(let count):
            (UInt32(CHARON_ARGUMENT_WRITE), 0, Array(repeating: 0, count: max(count, 0)))
        case .readWrite(let bytes): (UInt32(CHARON_ARGUMENT_READ_WRITE), 0, bytes)
        }
    }
}

/// What a command gave.
public struct RawResult: Sendable, Hashable {
    /// What it returned.
    public let value: Int32
    /// Its memory afterwards, or nothing if it had none.
    public let memory: [UInt8]

    init(_ completion: Completion) {
        value = Int32(bitPattern: completion.transferred)
        memory = completion.data
    }
}

extension File {
    /// Runs an `fcntl(2)` command that charon knows, with a number or nothing, and returns its
    /// result. A command that may wait needs the quirk `rawControlMayBlock`. Windows has none.
    public func fcntl(_ command: Int32, _ value: Int32? = nil) async throws(CharonError) -> Int32 {
        let ended = try await run { native, number, tag throws(CharonError) in
            try native.fcntl(number, command, value, tag: tag)
        }
        return RawResult(ended).value
    }

    /// Runs any `fcntl(2)` command.
    ///
    /// The caller vouches that the command uses only the memory of its argument, keeps no pointer,
    /// and changes nothing that the engine relies on: `O_NONBLOCK`, close-on-exec, duplicates of the
    /// descriptor, and signals to the process. One that charon does not know needs a library built
    /// with `charon_hazmat`, and the quirk `rawControlMayBlock`.
    @unsafe public func unsafeFcntl(
        _ command: Int32, _ argument: RawArgument = .none
    ) async throws(CharonError) -> RawResult {
        RawResult(
            try await run { native, number, tag throws(CharonError) in
                try native.unsafeFcntl(number, command, argument, tag: tag)
            })
    }

    /// Runs an `ioctl(2)` request, or a control code of Windows. The caller vouches for it as for
    /// `unsafeFcntl`. It needs a library built with `charon_hazmat`, and the quirk
    /// `rawControlMayBlock`.
    @unsafe public func unsafeIoctl(
        _ request: UInt64, _ argument: RawArgument = .none
    ) async throws(CharonError) -> RawResult {
        RawResult(
            try await run { native, number, tag throws(CharonError) in
                try native.unsafeIoctl(number, request, argument, tag: tag)
            })
    }

    /// Gives a command of io_uring to the driver of the file. `payload` has 16 or 80 bytes, and the
    /// driver gets a copy of `data`. The caller vouches for it as for `unsafeFcntl`. It needs a
    /// library built with `charon_hazmat`.
    @unsafe public func unsafeUringCommand(
        _ command: UInt32, payload: [UInt8], data: [UInt8] = []
    ) async throws(CharonError) -> RawResult {
        RawResult(
            try await run { native, number, tag throws(CharonError) in
                try native.unsafeUringCommand(number, command, payload, data, tag: tag)
            })
    }
}
