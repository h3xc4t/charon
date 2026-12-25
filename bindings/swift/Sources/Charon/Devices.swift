/// What can happen to a file or directory.
public struct Changes: OptionSet, Sendable {
    public let rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// A name of the file was removed. It may have others.
    public static let delete = Self(rawValue: 1)
    /// The contents changed, or the entries of a directory.
    public static let write = Self(rawValue: 2)
    /// A write made the file longer.
    public static let extend = Self(rawValue: 4)
    /// The attributes changed, or the size by truncation.
    public static let attributes = Self(rawValue: 8)
    /// The file got another name.
    public static let link = Self(rawValue: 16)
    /// The file was renamed.
    public static let rename = Self(rawValue: 32)
    /// The file system was unmounted. This ends each watch.
    public static let revoke = Self(rawValue: 64)
}

/// What can happen on a serial line.
public struct LineEvents: OptionSet, Sendable {
    public let rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// A byte arrived. Windows only.
    public static let input = Self(rawValue: 1)
    /// The last byte to send left the buffer. Windows only.
    public static let outputEmpty = Self(rawValue: 4)
    /// Clear to send changed.
    public static let cts = Self(rawValue: 8)
    /// Data set ready changed.
    public static let dsr = Self(rawValue: 16)
    /// Carrier detect changed.
    public static let carrier = Self(rawValue: 32)
    /// The peer sent a break. Windows only.
    public static let lineBreak = Self(rawValue: 64)
    /// A byte arrived broken or was lost. Windows only.
    public static let error = Self(rawValue: 128)
    /// The line rang, or stopped to.
    public static let ring = Self(rawValue: 256)
}

/// What a serial line has not given or sent yet.
public struct SerialQueues: OptionSet, Sendable {
    public let rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// Bytes that came and were not read.
    public static let received = Self(rawValue: 1)
    /// Bytes that were written and not sent.
    public static let unsent = Self(rawValue: 2)
}

/// A kind of transfer with an I2C device.
public enum SmbusTransfer: UInt32, Sendable {
    /// Only the address, with the read bit.
    case quickRead = 0
    /// Only the address, with the write bit.
    case quickWrite = 1
    /// Read a byte without a command.
    case receiveByte = 2
    /// Write a byte without a command.
    case sendByte = 3
    /// Read the byte at a command.
    case readByte = 4
    /// Write a byte at a command.
    case writeByte = 5
    /// Read the word at a command.
    case readWord = 6
    /// Write a word at a command.
    case writeWord = 7
}

/// How a serial line sends and receives.
public struct SerialSettings: Sendable {
    /// The parity bit.
    public enum Parity: UInt32, Sendable {
        case none = 0
        case even = 1
        case odd = 2
    }

    /// How the ends stop each other.
    public enum Flow: UInt32, Sendable {
        case none = 0
        /// The RTS and CTS lines.
        case hardware = 1
        /// The characters XON and XOFF.
        case software = 2
    }

    /// Bits per second.
    public var baud: UInt32
    /// 5 to 8.
    public var dataBits: UInt32 = 8
    public var parity = Parity.none
    /// 1 or 2.
    public var stopBits: UInt32 = 1
    public var flow = Flow.none

    public init(baud: UInt32) {
        self.baud = baud
    }
}

extension File {
    /// Waits for one of these changes of the file or directory, and returns what happened. Linux
    /// needs io_uring, and illumos and Solaris need the quirk `watchMissesTruncation`. Windows
    /// takes only a directory, and only changes of its entries and attributes.
    public func watch(for changes: Changes) async throws(CharonError) -> Changes {
        let ended = try await run { native, number, tag throws(CharonError) in
            try native.watch(number, changes.rawValue, tag: tag)
        }
        return Changes(rawValue: UInt32(truncatingIfNeeded: ended.value))
    }

    /// Waits for the work behind a `sync_file` of Linux, such as that of a GPU.
    public func waitFence() async throws(CharonError) {
        try await run { native, number, tag throws(CharonError) in
            try native.fenceWait(number, tag: tag)
        }
    }

    /// Puts a serial line in raw mode with these settings. If the system does not take all of them,
    /// it gets the old ones back.
    public func configureSerial(_ settings: SerialSettings) async throws(CharonError) {
        try await run { native, number, tag throws(CharonError) in
            try native.serialConfigure(number, settings, tag: tag)
        }
    }

    /// Discards bytes of a serial line that were not read, or not sent.
    public func discardSerial(_ queues: SerialQueues) async throws(CharonError) {
        try await run { native, number, tag throws(CharonError) in
            try native.serialDiscard(number, queues.rawValue, tag: tag)
        }
    }

    /// Refuses further opens of a serial line, or allows them again.
    public func setExclusive(_ exclusive: Bool) async throws(CharonError) {
        try await run { native, number, tag throws(CharonError) in
            try native.serialExclusive(number, exclusive ? 1 : 0, tag: tag)
        }
    }

    /// Waits until a serial line has sent everything. This needs the quirk `poolMayWait`.
    public func drainSerial() async throws(CharonError) {
        try await run { native, number, tag throws(CharonError) in
            try native.serialDrain(number, tag: tag)
        }
    }

    /// Waits for one of these events of a serial line, and returns what happened. Linux needs the
    /// quirk `poolMayWait`. Only Linux and Windows have this.
    public func waitSerial(for events: LineEvents) async throws(CharonError) -> LineEvents {
        let ended = try await run { native, number, tag throws(CharonError) in
            try native.serialWait(number, events.rawValue, tag: tag)
        }
        return LineEvents(rawValue: UInt32(truncatingIfNeeded: ended.value))
    }

    /// Asks an I2C adapter of Linux for its functions, the bits `I2C_FUNC_*`.
    public func i2cFunctions() async throws(CharonError) -> UInt32 {
        let ended = try await run { native, number, tag throws(CharonError) in
            try native.i2cFunctions(number, tag: tag)
        }
        return UInt32(truncatingIfNeeded: ended.value)
    }

    /// Selects the device that later transfers go to, by its address from 0 to 127.
    public func selectI2c(_ address: UInt8) async throws(CharonError) {
        try await run { native, number, tag throws(CharonError) in
            try native.i2cSelect(number, address, tag: tag)
        }
    }

    /// Runs an SMBus transfer with the selected device, and returns the byte or word that it read.
    /// The command and the value are 0 for a transfer that has none.
    public func transferSmbus(_ transfer: SmbusTransfer, command: UInt8 = 0, value: UInt16 = 0)
        async throws(CharonError) -> UInt16
    {
        let ended = try await run { native, number, tag throws(CharonError) in
            try native.i2cTransfer(number, transfer.rawValue, command, value, tag: tag)
        }
        return UInt16(truncatingIfNeeded: ended.value)
    }
}
