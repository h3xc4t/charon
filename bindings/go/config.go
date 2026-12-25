package charon

// Quirks are what an engine may do that it refuses by default. docs/quirks.md of charon explains
// each. Combine them with |.
type Quirks uint32

// The quirks.
const (
	// QuirkLeakUnreleasedZeroCopy allows this. Linux: closing the engine waits at most the release
	// grace for zero-copy sends, then leaks their buffers.
	QuirkLeakUnreleasedZeroCopy Quirks = 1 << iota
	// QuirkSignalWaitMayBlock allows this. macOS: a wait for a signal can hold the thread of the
	// engine if other code takes the signal.
	QuirkSignalWaitMayBlock
	// QuirkConsoleEndNotifyOnly allows this. Windows: a wait for the end of the console only
	// reports it. The process still ends.
	QuirkConsoleEndNotifyOnly
	// QuirkConsoleInterruptMayNeverCome allows this. Windows: a wait for Ctrl-C may never end if
	// the console or a parent has disabled it.
	QuirkConsoleInterruptMayNeverCome
	// QuirkDNSMayBlock allows this. A name lookup can hold a worker without a limit.
	QuirkDNSMayBlock
	// QuirkLazyCommit allows this. A commit of memory may succeed although there is no memory
	// behind it.
	QuirkLazyCommit
	// QuirkMapMayLoseGranules allows this. A failed map or unmap of a file can lose a part of the
	// reservation.
	QuirkMapMayLoseGranules
	// QuirkOpenMayModifyAtFdLimit allows this. FreeBSD: allow opens that create or truncate. One
	// can do so and then fail at the limit of open files.
	QuirkOpenMayModifyAtFdLimit
	// QuirkReserveMayAllocateAtSizeLimit allows this. FreeBSD: allow reserving space for a file.
	// That can take space and then fail at the size limit.
	QuirkReserveMayAllocateAtSizeLimit
	// QuirkRawControlMayBlock allows this. A raw control can hold a worker without a limit.
	QuirkRawControlMayBlock
	// QuirkUnixPathConnectMayBlock allows this. A connect to a Unix socket may look up its path on
	// the thread of the engine.
	QuirkUnixPathConnectMayBlock
	// QuirkRecvHandlesLateCloexec allows this. A process started at the wrong time can inherit
	// received descriptors.
	QuirkRecvHandlesLateCloexec
	// QuirkWindowsSocketTransferMayLeak allows this. Windows: a failed transfer of a socket can
	// leave a copy in the receiver until that ends.
	QuirkWindowsSocketTransferMayLeak
	// QuirkDecommitMayLoseGranules allows this. BSD, macOS, illumos and Redox: a failed decommit of
	// memory can lose a part of the reservation.
	QuirkDecommitMayLoseGranules
	// QuirkClampRingEntries allows this. Linux: take the largest ring of the system if more entries
	// are asked for.
	QuirkClampRingEntries
	// QuirkCopyZeroCopySend allows this. Copy the data of a zero-copy send where the system cannot
	// do without.
	QuirkCopyZeroCopySend
	// QuirkCopyAcrossFilesystems allows this. Linux: copy through memory between file systems that
	// cannot copy themselves.
	QuirkCopyAcrossFilesystems
	// QuirkPoolMayWait allows this. Operations that wait for others may hold a worker without a
	// limit.
	QuirkPoolMayWait
	// QuirkMemAdviseRoundsOut allows this. Advice about memory may also reach what shares its first
	// and last page.
	QuirkMemAdviseRoundsOut
	// QuirkWindowsDiscardMayKeepBytes allows this. Windows: discarded memory may keep its old bytes
	// instead of reading as zeros.
	QuirkWindowsDiscardMayKeepBytes
	// QuirkWindowsPopulateMayFaultLater allows this. Windows: populating memory is only a hint.
	QuirkWindowsPopulateMayFaultLater
	// QuirkWatchMissesTruncation allows this. illumos and Solaris: allow watching files, which
	// reports no truncation.
	QuirkWatchMissesTruncation
	// QuirkAlertableWaits allows this. Windows: allow the backend that also runs procedure calls
	// queued to the thread of the engine.
	QuirkAlertableWaits
	// QuirkOffloadMayBlock allows this. Allow offload. A function can hold a worker for ever, and
	// freeing the engine waits for it.
	QuirkOffloadMayBlock
)

// Backends are what an engine may use of what the system has. Combine them with |.
type Backends uint32

// The backends.
const (
	// BackendInline runs what never blocks at once on the thread of the engine.
	BackendInline Backends = 1 << iota
	// BackendLinuxIoUring is Linux io_uring.
	BackendLinuxIoUring
	// BackendLinuxEpoll is Linux epoll.
	BackendLinuxEpoll
	// BackendLinuxLibaio is Linux native AIO.
	BackendLinuxLibaio
	// BackendWinIoring is Windows IoRing.
	BackendWinIoring
	// BackendWinRio is Windows registered I/O.
	BackendWinRio
	// BackendWinIocp is Windows I/O completion ports.
	BackendWinIocp
	// BackendWinApc is Windows alertable I/O. Needs the quirk ALERTABLE_WAITS.
	BackendWinApc
	// BackendDarwinKqueue is macOS kqueue.
	BackendDarwinKqueue
	// BackendDarwinPosixAio is macOS kernel AIO.
	BackendDarwinPosixAio
	// BackendBsdKqueue is BSD kqueue.
	BackendBsdKqueue
	// BackendBsdKernelAio is FreeBSD kernel AIO.
	BackendBsdKernelAio
	// BackendSolarisEventPorts is illumos and Solaris event ports.
	BackendSolarisEventPorts
	// BackendSolarisDevpoll is illumos and Solaris /dev/poll.
	BackendSolarisDevpoll
	// BackendRedoxEvent is Redox events.
	BackendRedoxEvent
	// BackendPosixPoll is poll and ppoll.
	BackendPosixPoll
	// BackendCPUBound is parallel work on the processors, in builds that have it.
	BackendCPUBound
	// BackendBlockingPool is threads for calls that block.
	BackendBlockingPool
)
