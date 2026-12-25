/// A failure, with what the operation did before it.
public struct CharonError: Error, Hashable {
    /// What failed, alike on every system. A newer library may report kinds that have no name here.
    public struct Kind: RawRepresentable, Hashable, Sendable, CustomStringConvertible {
        public let rawValue: UInt32

        public init(rawValue: UInt32) {
            self.rawValue = rawValue
        }

        public var description: String { errorName(rawValue) }

        /// The operation was canceled, or the engine is shutting down.
        public static let canceled = Kind(rawValue: 1)
        /// The time limit passed.
        public static let timedOut = Kind(rawValue: 2)
        /// It would have to wait.
        public static let wouldBlock = Kind(rawValue: 3)
        /// A signal interrupted the call.
        public static let interrupted = Kind(rawValue: 4)
        /// There is no such file or operation.
        public static let notFound = Kind(rawValue: 5)
        /// The system does not allow it.
        public static let permissionDenied = Kind(rawValue: 6)
        /// The file is closed, or not open for this.
        public static let badDescriptor = Kind(rawValue: 7)
        /// An argument is wrong.
        public static let invalidInput = Kind(rawValue: 8)
        /// The engine is full, or the file is in use.
        public static let busy = Kind(rawValue: 9)
        /// This system or engine cannot do it.
        public static let unsupported = Kind(rawValue: 10)
        /// The reader is gone.
        public static let brokenPipe = Kind(rawValue: 11)
        /// The peer refused the connection.
        public static let connectionRefused = Kind(rawValue: 12)
        /// The peer reset the connection.
        public static let connectionReset = Kind(rawValue: 13)
        /// The connection was aborted.
        public static let connectionAborted = Kind(rawValue: 14)
        /// The socket is not connected.
        public static let notConnected = Kind(rawValue: 15)
        /// The address is in use.
        public static let addressInUse = Kind(rawValue: 16)
        /// The address is not of this machine.
        public static let addressNotAvailable = Kind(rawValue: 17)
        /// The file exists.
        public static let alreadyExists = Kind(rawValue: 18)
        /// A part of the path is not a directory.
        public static let notADirectory = Kind(rawValue: 19)
        /// It is a directory.
        public static let isADirectory = Kind(rawValue: 20)
        /// The directory is not empty.
        public static let directoryNotEmpty = Kind(rawValue: 21)
        /// The paths are on two file systems.
        public static let crossesDevices = Kind(rawValue: 22)
        /// The system is short of something for now.
        public static let tryAgain = Kind(rawValue: 23)
        /// There is no memory.
        public static let outOfMemory = Kind(rawValue: 24)
        /// A limit of the system is reached.
        public static let limitReached = Kind(rawValue: 25)
        /// A pointer is wrong.
        public static let badAddress = Kind(rawValue: 26)
        /// The data is malformed.
        public static let invalidData = Kind(rawValue: 27)
        /// A step before it in a graph failed.
        public static let fenceFailed = Kind(rawValue: 28)
        /// Anything else. The code of the operating system may tell more.
        public static let other = Kind(rawValue: 29)
        /// The engine is shut down, and every completion was taken.
        public static let closed = Kind(rawValue: 1000)
        /// The library failed inside. Release the engine.
        public static let panic = Kind(rawValue: 1001)
    }

    /// What an operation did although it did not complete.
    public enum Effect: UInt32, Sendable {
        /// It changed nothing.
        case none = 0
        /// Some bytes moved first.
        case partial = 1
        /// Some bytes moved first, and others are gone.
        case partialLoss = 2
        /// It took full effect although it was canceled.
        case committed = 3
        /// What it did is unknown.
        case uncertain = 4
    }

    public let kind: Kind
    /// The code of the system, or 0.
    public let osCode: Int32
    public let effect: Effect
    /// Bytes that moved before the failure.
    public let transferred: Int
    /// Bytes that are gone.
    public let lost: Int

    init(_ kind: Kind, osCode: Int32 = 0) {
        self.kind = kind
        self.osCode = osCode
        effect = .none
        transferred = 0
        lost = 0
    }

    init(_ completion: Completion) {
        kind = completion.outcome == Outcome.canceled ? .canceled : Kind(rawValue: completion.kind)
        osCode = completion.osCode
        effect = Effect(rawValue: completion.effect) ?? .uncertain
        transferred = Int(completion.transferred)
        lost = Int(completion.lost)
    }
}

enum Outcome {
    static let completed: UInt32 = 1
    static let canceled: UInt32 = 2
}
