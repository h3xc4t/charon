namespace Charon;

/// <summary>What an engine may do that it refuses by default. docs/quirks.md of charon explains each.</summary>
[Flags]
public enum Quirks
{
    /// <summary>The defaults.</summary>
    None = 0,

    /// <summary>
    /// Linux: closing the engine waits at most the release grace for zero-copy sends, then leaks their buffers.
    /// </summary>
    LeakUnreleasedZeroCopy = 1 << 0,

    /// <summary>
    /// macOS: a wait for a signal can hold the thread of the engine if other code takes the signal.
    /// </summary>
    SignalWaitMayBlock = 1 << 1,

    /// <summary>
    /// Windows: a wait for the end of the console only reports it. The process still ends.
    /// </summary>
    ConsoleEndNotifyOnly = 1 << 2,

    /// <summary>
    /// Windows: a wait for Ctrl-C may never end if the console or a parent has disabled it.
    /// </summary>
    ConsoleInterruptMayNeverCome = 1 << 3,

    /// <summary>A name lookup can hold a worker without a limit.</summary>
    DnsMayBlock = 1 << 4,

    /// <summary>A commit of memory may succeed although there is no memory behind it.</summary>
    LazyCommit = 1 << 5,

    /// <summary>A failed map or unmap of a file can lose a part of the reservation.</summary>
    MapMayLoseGranules = 1 << 6,

    /// <summary>
    /// FreeBSD: allow opens that create or truncate. One can do so and then fail at the limit of open files.
    /// </summary>
    OpenMayModifyAtFdLimit = 1 << 7,

    /// <summary>
    /// FreeBSD: allow reserving space for a file. That can take space and then fail at the size limit.
    /// </summary>
    ReserveMayAllocateAtSizeLimit = 1 << 8,

    /// <summary>A raw control can hold a worker without a limit.</summary>
    RawControlMayBlock = 1 << 9,

    /// <summary>
    /// A connect to a Unix socket may look up its path on the thread of the engine.
    /// </summary>
    UnixPathConnectMayBlock = 1 << 10,

    /// <summary>A process started at the wrong time can inherit received descriptors.</summary>
    RecvHandlesLateCloexec = 1 << 11,

    /// <summary>
    /// Windows: a failed transfer of a socket can leave a copy in the receiver until that ends.
    /// </summary>
    WindowsSocketTransferMayLeak = 1 << 12,

    /// <summary>
    /// BSD, macOS, illumos and Redox: a failed decommit of memory can lose a part of the reservation.
    /// </summary>
    DecommitMayLoseGranules = 1 << 13,

    /// <summary>Linux: take the largest ring of the system if more entries are asked for.</summary>
    ClampRingEntries = 1 << 14,

    /// <summary>Copy the data of a zero-copy send where the system cannot do without.</summary>
    CopyZeroCopySend = 1 << 15,

    /// <summary>
    /// Linux: copy through memory between file systems that cannot copy themselves.
    /// </summary>
    CopyAcrossFilesystems = 1 << 16,

    /// <summary>Operations that wait for others may hold a worker without a limit.</summary>
    PoolMayWait = 1 << 17,

    /// <summary>Advice about memory may also reach what shares its first and last page.</summary>
    MemAdviseRoundsOut = 1 << 18,

    /// <summary>
    /// Windows: discarded memory may keep its old bytes instead of reading as zeros.
    /// </summary>
    WindowsDiscardMayKeepBytes = 1 << 19,

    /// <summary>Windows: populating memory is only a hint.</summary>
    WindowsPopulateMayFaultLater = 1 << 20,

    /// <summary>illumos and Solaris: allow watching files, which reports no truncation.</summary>
    WatchMissesTruncation = 1 << 21,

    /// <summary>
    /// Windows: allow the backend that also runs procedure calls queued to the thread of the engine.
    /// </summary>
    AlertableWaits = 1 << 22,

    /// <summary>
    /// Allow offload. A function can hold a worker for ever, and freeing the engine waits for it.
    /// </summary>
    OffloadMayBlock = 1 << 23,
}

/// <summary>What an engine may use of what the system has.</summary>
[Flags]
public enum Backends
{
    /// <summary>All of them.</summary>
    None = 0,

    /// <summary>What never blocks runs at once on the thread of the engine.</summary>
    Inline = 1 << 0,

    /// <summary>Linux io_uring.</summary>
    LinuxIoUring = 1 << 1,

    /// <summary>Linux epoll.</summary>
    LinuxEpoll = 1 << 2,

    /// <summary>Linux native AIO.</summary>
    LinuxLibaio = 1 << 3,

    /// <summary>Windows IoRing.</summary>
    WinIoring = 1 << 4,

    /// <summary>Windows registered I/O.</summary>
    WinRio = 1 << 5,

    /// <summary>Windows I/O completion ports.</summary>
    WinIocp = 1 << 6,

    /// <summary>Windows alertable I/O. Needs the quirk ALERTABLE_WAITS.</summary>
    WinApc = 1 << 7,

    /// <summary>macOS kqueue.</summary>
    DarwinKqueue = 1 << 8,

    /// <summary>macOS kernel AIO.</summary>
    DarwinPosixAio = 1 << 9,

    /// <summary>BSD kqueue.</summary>
    BsdKqueue = 1 << 10,

    /// <summary>FreeBSD kernel AIO.</summary>
    BsdKernelAio = 1 << 11,

    /// <summary>illumos and Solaris event ports.</summary>
    SolarisEventPorts = 1 << 12,

    /// <summary>illumos and Solaris /dev/poll.</summary>
    SolarisDevpoll = 1 << 13,

    /// <summary>Redox events.</summary>
    RedoxEvent = 1 << 14,

    /// <summary>poll and ppoll.</summary>
    PosixPoll = 1 << 15,

    /// <summary>Parallel work on the processors, in builds that have it.</summary>
    CpuBound = 1 << 16,

    /// <summary>Threads for calls that block.</summary>
    BlockingPool = 1 << 17,
}

/// <summary>The settings of an engine.</summary>
public sealed record EngineOptions
{
    /// <summary>The most operations that run at once, and the most open files.</summary>
    public int Capacity { get; init; } = 256;

    /// <summary>The number of threads for calls that block.</summary>
    public int Workers { get; init; } = 4;

    /// <summary>None by default.</summary>
    public Quirks Quirks { get; init; }

    /// <summary>All by default.</summary>
    public Backends Backends { get; init; }

    /// <summary>The submission entries of Linux io_uring.</summary>
    public int RingEntries { get; init; } = 256;

    /// <summary>The number of threads that the engine may add under load.</summary>
    public int ElasticWorkers { get; init; }

    /// <summary>How long such a thread waits for work before it ends.</summary>
    public TimeSpan ElasticIdle { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// The longest wait at the end under <see cref="Quirks.LeakUnreleasedZeroCopy"/>.
    /// </summary>
    public TimeSpan ReleaseGrace { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>
    /// The buffers for <see cref="CharonSocket.ReceiveStreamAsync"/> and
    /// <see cref="CharonFile.ReadStreamAsync"/>, a power of two up to 32768. With 0 the engine has
    /// no such streams.
    /// </summary>
    public int StreamBuffers { get; init; }

    /// <summary>The size of each.</summary>
    public int StreamBufferSize { get; init; } = 4096;
}
