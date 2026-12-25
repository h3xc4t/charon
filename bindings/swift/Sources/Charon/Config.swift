/// What an engine may do that it refuses by default. docs/quirks.md of charon explains each.
public struct Quirks: OptionSet, Sendable {
    public let rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// Linux: closing the engine waits at most the release grace for zero-copy sends, then leaks
    /// their buffers.
    public static let leakUnreleasedZeroCopy = Quirks(rawValue: 1 << 0)
    /// macOS: a wait for a signal can hold the thread of the engine if other code takes the signal.
    public static let signalWaitMayBlock = Quirks(rawValue: 1 << 1)
    /// Windows: a wait for the end of the console only reports it. The process still ends.
    public static let consoleEndNotifyOnly = Quirks(rawValue: 1 << 2)
    /// Windows: a wait for Ctrl-C may never end if the console or a parent has disabled it.
    public static let consoleInterruptMayNeverCome = Quirks(rawValue: 1 << 3)
    /// A name lookup can hold a worker without a limit.
    public static let dnsMayBlock = Quirks(rawValue: 1 << 4)
    /// A commit of memory may succeed although there is no memory behind it.
    public static let lazyCommit = Quirks(rawValue: 1 << 5)
    /// A failed map or unmap of a file can lose a part of the reservation.
    public static let mapMayLoseGranules = Quirks(rawValue: 1 << 6)
    /// FreeBSD: allow opens that create or truncate. One can do so and then fail at the limit of
    /// open files.
    public static let openMayModifyAtFdLimit = Quirks(rawValue: 1 << 7)
    /// FreeBSD: allow reserving space for a file. That can take space and then fail at the size
    /// limit.
    public static let reserveMayAllocateAtSizeLimit = Quirks(rawValue: 1 << 8)
    /// A raw control can hold a worker without a limit.
    public static let rawControlMayBlock = Quirks(rawValue: 1 << 9)
    /// A connect to a Unix socket may look up its path on the thread of the engine.
    public static let unixPathConnectMayBlock = Quirks(rawValue: 1 << 10)
    /// A process started at the wrong time can inherit received descriptors.
    public static let recvHandlesLateCloexec = Quirks(rawValue: 1 << 11)
    /// Windows: a failed transfer of a socket can leave a copy in the receiver until that ends.
    public static let windowsSocketTransferMayLeak = Quirks(rawValue: 1 << 12)
    /// BSD, macOS, illumos and Redox: a failed decommit of memory can lose a part of the
    /// reservation.
    public static let decommitMayLoseGranules = Quirks(rawValue: 1 << 13)
    /// Linux: take the largest ring of the system if more entries are asked for.
    public static let clampRingEntries = Quirks(rawValue: 1 << 14)
    /// Copy the data of a zero-copy send where the system cannot do without.
    public static let copyZeroCopySend = Quirks(rawValue: 1 << 15)
    /// Linux: copy through memory between file systems that cannot copy themselves.
    public static let copyAcrossFilesystems = Quirks(rawValue: 1 << 16)
    /// Operations that wait for others may hold a worker without a limit.
    public static let poolMayWait = Quirks(rawValue: 1 << 17)
    /// Advice about memory may also reach what shares its first and last page.
    public static let memAdviseRoundsOut = Quirks(rawValue: 1 << 18)
    /// Windows: discarded memory may keep its old bytes instead of reading as zeros.
    public static let windowsDiscardMayKeepBytes = Quirks(rawValue: 1 << 19)
    /// Windows: populating memory is only a hint.
    public static let windowsPopulateMayFaultLater = Quirks(rawValue: 1 << 20)
    /// illumos and Solaris: allow watching files, which reports no truncation.
    public static let watchMissesTruncation = Quirks(rawValue: 1 << 21)
    /// Windows: allow the backend that also runs procedure calls queued to the thread of the
    /// engine.
    public static let alertableWaits = Quirks(rawValue: 1 << 22)
    /// Allow offload. A function can hold a worker for ever, and freeing the engine waits for it.
    public static let offloadMayBlock = Quirks(rawValue: 1 << 23)
}

/// What an engine may use of what the system has.
public struct Backends: OptionSet, Sendable {
    public let rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// What never blocks runs at once on the thread of the engine.
    public static let inline = Backends(rawValue: 1 << 0)
    /// Linux io_uring.
    public static let linuxIoUring = Backends(rawValue: 1 << 1)
    /// Linux epoll.
    public static let linuxEpoll = Backends(rawValue: 1 << 2)
    /// Linux native AIO.
    public static let linuxLibaio = Backends(rawValue: 1 << 3)
    /// Windows IoRing.
    public static let winIoring = Backends(rawValue: 1 << 4)
    /// Windows registered I/O.
    public static let winRio = Backends(rawValue: 1 << 5)
    /// Windows I/O completion ports.
    public static let winIocp = Backends(rawValue: 1 << 6)
    /// Windows alertable I/O. Needs the quirk ALERTABLE_WAITS.
    public static let winApc = Backends(rawValue: 1 << 7)
    /// macOS kqueue.
    public static let darwinKqueue = Backends(rawValue: 1 << 8)
    /// macOS kernel AIO.
    public static let darwinPosixAio = Backends(rawValue: 1 << 9)
    /// BSD kqueue.
    public static let bsdKqueue = Backends(rawValue: 1 << 10)
    /// FreeBSD kernel AIO.
    public static let bsdKernelAio = Backends(rawValue: 1 << 11)
    /// illumos and Solaris event ports.
    public static let solarisEventPorts = Backends(rawValue: 1 << 12)
    /// illumos and Solaris /dev/poll.
    public static let solarisDevpoll = Backends(rawValue: 1 << 13)
    /// Redox events.
    public static let redoxEvent = Backends(rawValue: 1 << 14)
    /// poll and ppoll.
    public static let posixPoll = Backends(rawValue: 1 << 15)
    /// Parallel work on the processors, in builds that have it.
    public static let cpuBound = Backends(rawValue: 1 << 16)
    /// Threads for calls that block.
    public static let blockingPool = Backends(rawValue: 1 << 17)
}

/// The settings of an engine.
public struct Config: Sendable {
    /// The most operations that run at once, and the most open files.
    public var capacity: UInt32
    /// The number of threads for calls that block.
    public var workers: UInt32
    public var quirks: Quirks = []
    /// Empty means all.
    public var backends: Backends = []
    /// The submission entries of Linux io_uring.
    public var ringEntries: UInt32 = 256
    /// The number of threads that the engine may add under load.
    public var elasticWorkers: UInt32 = 0
    /// How long such a thread waits for work before it ends.
    public var elasticIdle: Duration = .seconds(10)
    /// The longest wait at the end under `Quirks.leakUnreleasedZeroCopy`.
    public var releaseGrace: Duration = .seconds(5)
    /// The buffers for `Socket.receiveStream` and `File.readStream`, a power of two up to 32768. With
    /// 0 the engine has no such streams.
    public var streamBuffers: UInt32 = 0
    /// The size of each.
    public var streamBufferSize: UInt32 = 4096

    public init(capacity: UInt32 = 256, workers: UInt32 = 4) {
        self.capacity = capacity
        self.workers = workers
    }

    /// At least one, because 0 takes the default.
    static func milliseconds(_ time: Duration) throws(CharonError) -> UInt32 {
        guard time >= .zero, let count = UInt32(exactly: (time / .milliseconds(1)).rounded(.up))
        else { throw CharonError(.invalidInput) }
        return max(count, 1)
    }
}
