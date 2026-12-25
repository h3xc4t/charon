//! Constants for the settings of an engine. The numbers are those of [`Quirks`](charon::quirks::Quirks)
//! and [`BackendMask`](charon::backend::BackendMask).

/// Linux: closing the engine waits at most the release grace for zero-copy sends, then leaks their
/// buffers.
pub const CHARON_QUIRK_LEAK_UNRELEASED_ZERO_COPY: u32 = 1 << 0;
/// macOS: a wait for a signal can hold the thread of the engine if other code takes the signal.
pub const CHARON_QUIRK_SIGNAL_WAIT_MAY_BLOCK: u32 = 1 << 1;
/// Windows: a wait for the end of the console only reports it. The process still ends.
pub const CHARON_QUIRK_CONSOLE_END_NOTIFY_ONLY: u32 = 1 << 2;
/// Windows: a wait for Ctrl-C may never end if the console or a parent has disabled it.
pub const CHARON_QUIRK_CONSOLE_INTERRUPT_MAY_NEVER_COME: u32 = 1 << 3;
/// A name lookup can hold a worker without a limit.
pub const CHARON_QUIRK_DNS_MAY_BLOCK: u32 = 1 << 4;
/// A commit of memory may succeed although there is no memory behind it.
pub const CHARON_QUIRK_LAZY_COMMIT: u32 = 1 << 5;
/// A failed map or unmap of a file can lose a part of the reservation.
pub const CHARON_QUIRK_MAP_MAY_LOSE_GRANULES: u32 = 1 << 6;
/// FreeBSD: allow opens that create or truncate. One can do so and then fail at the limit of open
/// files.
pub const CHARON_QUIRK_OPEN_MAY_MODIFY_AT_FD_LIMIT: u32 = 1 << 7;
/// FreeBSD: allow reserving space for a file. That can take space and then fail at the size limit.
pub const CHARON_QUIRK_RESERVE_MAY_ALLOCATE_AT_SIZE_LIMIT: u32 = 1 << 8;
/// A raw control can hold a worker without a limit.
pub const CHARON_QUIRK_RAW_CONTROL_MAY_BLOCK: u32 = 1 << 9;
/// A connect to a Unix socket may look up its path on the thread of the engine.
pub const CHARON_QUIRK_UNIX_PATH_CONNECT_MAY_BLOCK: u32 = 1 << 10;
/// A process started at the wrong time can inherit received descriptors.
pub const CHARON_QUIRK_RECV_HANDLES_LATE_CLOEXEC: u32 = 1 << 11;
/// Windows: a failed transfer of a socket can leave a copy in the receiver until that ends.
pub const CHARON_QUIRK_WINDOWS_SOCKET_TRANSFER_MAY_LEAK: u32 = 1 << 12;
/// BSD, macOS, illumos and Redox: a failed decommit of memory can lose a part of the reservation.
pub const CHARON_QUIRK_DECOMMIT_MAY_LOSE_GRANULES: u32 = 1 << 13;
/// Linux: take the largest ring of the system if more entries are asked for.
pub const CHARON_QUIRK_CLAMP_RING_ENTRIES: u32 = 1 << 14;
/// Copy the data of a zero-copy send where the system cannot do without.
pub const CHARON_QUIRK_COPY_ZERO_COPY_SEND: u32 = 1 << 15;
/// Linux: copy through memory between file systems that cannot copy themselves.
pub const CHARON_QUIRK_COPY_ACROSS_FILESYSTEMS: u32 = 1 << 16;
/// Operations that wait for others may hold a worker without a limit.
pub const CHARON_QUIRK_POOL_MAY_WAIT: u32 = 1 << 17;
/// Advice about memory may also reach what shares its first and last page.
pub const CHARON_QUIRK_MEM_ADVISE_ROUNDS_OUT: u32 = 1 << 18;
/// Windows: discarded memory may keep its old bytes instead of reading as zeros.
pub const CHARON_QUIRK_WINDOWS_DISCARD_MAY_KEEP_BYTES: u32 = 1 << 19;
/// Windows: populating memory is only a hint.
pub const CHARON_QUIRK_WINDOWS_POPULATE_MAY_FAULT_LATER: u32 = 1 << 20;
/// illumos and Solaris: allow watching files, which reports no truncation.
pub const CHARON_QUIRK_WATCH_MISSES_TRUNCATION: u32 = 1 << 21;
/// Windows: allow the backend that also runs procedure calls queued to the thread of the engine.
pub const CHARON_QUIRK_ALERTABLE_WAITS: u32 = 1 << 22;
/// Allow offload. A function can hold a worker for ever, and freeing the engine waits for it.
pub const CHARON_QUIRK_OFFLOAD_MAY_BLOCK: u32 = 1 << 23;
/// What never blocks runs at once on the thread of the engine.
pub const CHARON_BACKEND_INLINE: u32 = 1 << 0;
/// Linux io_uring.
pub const CHARON_BACKEND_LINUX_IO_URING: u32 = 1 << 1;
/// Linux epoll.
pub const CHARON_BACKEND_LINUX_EPOLL: u32 = 1 << 2;
/// Linux native AIO.
pub const CHARON_BACKEND_LINUX_LIBAIO: u32 = 1 << 3;
/// Windows IoRing.
pub const CHARON_BACKEND_WIN_IORING: u32 = 1 << 4;
/// Windows registered I/O.
pub const CHARON_BACKEND_WIN_RIO: u32 = 1 << 5;
/// Windows I/O completion ports.
pub const CHARON_BACKEND_WIN_IOCP: u32 = 1 << 6;
/// Windows alertable I/O. Needs the quirk ALERTABLE_WAITS.
pub const CHARON_BACKEND_WIN_APC: u32 = 1 << 7;
/// macOS kqueue.
pub const CHARON_BACKEND_DARWIN_KQUEUE: u32 = 1 << 8;
/// macOS kernel AIO.
pub const CHARON_BACKEND_DARWIN_POSIX_AIO: u32 = 1 << 9;
/// BSD kqueue.
pub const CHARON_BACKEND_BSD_KQUEUE: u32 = 1 << 10;
/// FreeBSD kernel AIO.
pub const CHARON_BACKEND_BSD_KERNEL_AIO: u32 = 1 << 11;
/// illumos and Solaris event ports.
pub const CHARON_BACKEND_SOLARIS_EVENT_PORTS: u32 = 1 << 12;
/// illumos and Solaris /dev/poll.
pub const CHARON_BACKEND_SOLARIS_DEVPOLL: u32 = 1 << 13;
/// Redox events.
pub const CHARON_BACKEND_REDOX_EVENT: u32 = 1 << 14;
/// poll and ppoll.
pub const CHARON_BACKEND_POSIX_POLL: u32 = 1 << 15;
/// Parallel work on the processors, in builds that have it.
pub const CHARON_BACKEND_CPU_BOUND: u32 = 1 << 16;
/// Threads for calls that block.
pub const CHARON_BACKEND_BLOCKING_POOL: u32 = 1 << 17;
