//! Choices about operating-system behaviour that would otherwise break a
//! promise the engine makes.
//!
//! A quirk is something a kernel does that charon cannot hide without
//! a cost: waiting indefinitely, leaking memory, copying, or refusing an
//! operation. Each one is described in `docs/quirks.md`: what the system
//! does, which promise it threatens, the options and why the default is
//! the default. The engine never picks the costly side on its own; a flag
//! in [`Config::quirks`](crate::engine::Config::quirks) does.
//!
//! The empty set is the default for every quirk. Each flag opts into the
//! alternative, so adding a quirk never changes an existing configuration.

use bitflags::bitflags;

bitflags! {
    /// Opt-in alternatives to the default handling of each quirk. See
    /// `docs/quirks.md` for each entry by its number.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
    pub struct Quirks: u32 {
        /// **Q1, zero-copy release at teardown (io_uring).** A zero-copy
        /// send's buffer comes back only when the kernel stops reading it,
        /// which for TCP is when the peer acknowledges the data or the
        /// socket closes. Cancelling cannot shorten that. By default,
        /// dropping the engine waits for it, so a peer that stops reading
        /// keeps [`Engine::scope`](crate::engine::Engine::scope) from
        /// returning.
        ///
        /// With this flag, once every operation still in flight is such a
        /// send, teardown waits at most
        /// [`Config::release_grace`](crate::engine::Config::release_grace)
        /// and then leaks those buffers: they are never freed, and the
        /// kernel keeps the pages it holds. Nothing else is leaked.
        const LEAK_UNRELEASED_ZERO_COPY = 1 << 0;

        /// **Q2, signal waits on Apple systems (kqueue).** kqueue reports
        /// that a signal came (`EVFILT_SIGNAL`) but cannot take it, and
        /// Apple systems lack `sigtimedwait`, the call that takes a pending
        /// signal without waiting. By default
        /// [`SyscallOp::SignalWait`](crate::op::SyscallOp::SignalWait) is
        /// therefore refused there.
        ///
        /// With this flag the kqueue driver takes the signal with
        /// `sigpending` and then `sigwait`. Active waits also check pending
        /// signals at intervals of up to 10 ms while waiting in kqueue
        /// because thread-directed signals do not wake its signal filter.
        /// If another thread takes the signal
        /// between the two calls, `sigwait` blocks the engine's thread
        /// until another signal of the set comes (P6). An engine that is
        /// not on the main thread sends itself a signal of the set to find
        /// one that is pending for the process, and one that is sent to its
        /// thread as a wait starts can merge with it. The sender is not
        /// reported: [`SignalInfo::origin`](crate::op::SignalInfo::origin)
        /// is `None`. No effect on other systems.
        const SIGNAL_WAIT_MAY_BLOCK = 1 << 1;

        /// **Q3, console close, log-off and shutdown (Windows).** Close
        /// and shutdown end the process whatever its handler does:
        /// returning from the handler lets the system end it at once, and
        /// a handler that does not return is cut off after the system's
        /// grace period. A wait cannot take them, only report them.
        /// Log-off reaches only services, which outlive it. By
        /// default a
        /// [`SyscallOp::SignalWait`](crate::op::SyscallOp::SignalWait)
        /// whose set has [`Signal::Hangup`](crate::op::Signal::Hangup)
        /// (console closed) or [`Signal::Terminate`](crate::op::Signal::Terminate)
        /// (log-off, shutdown) is therefore refused there.
        ///
        /// With this flag such a wait is accepted. While one is in flight
        /// (in any engine of the process), charon's console handler reports
        /// the event to it. For close and shutdown it then parks its
        /// thread, so the process has until the grace runs out (or until
        /// it exits by itself) to act on it: the signal is notified, not
        /// taken, and the process still ends (P10). Log-off it leaves to
        /// the default handler afterwards, which keeps a service running.
        /// No effect on other systems.
        const CONSOLE_END_NOTIFY_ONLY = 1 << 2;

        /// **Q4, Ctrl-C waits (Windows).** A process can have Ctrl-C
        /// disabled without being able to tell: the console's input mode
        /// without `ENABLE_PROCESSED_INPUT` (any process sharing the
        /// console can set it, at any time), the ignore attribute
        /// inherited from its parent (`SetConsoleCtrlHandler(NULL, TRUE)`,
        /// or a parent that started it with `CREATE_NEW_PROCESS_GROUP`),
        /// or a debugger that handles `DBG_CONTROL_C`. A wait for Ctrl-C
        /// then never ends, unless cancelled. By default a
        /// [`SyscallOp::SignalWait`](crate::op::SyscallOp::SignalWait)
        /// whose set has [`Signal::Interrupt`](crate::op::Signal::Interrupt)
        /// is therefore refused there; Ctrl-Break
        /// ([`Signal::Quit`](crate::op::Signal::Quit)) is always delivered
        /// and needs nothing.
        ///
        /// With this flag such a wait is accepted, and takes Ctrl-C if it
        /// comes (P10). No effect on other systems.
        const CONSOLE_INTERRUPT_MAY_NEVER_COME = 1 << 3;

        /// Q5: name lookups may wait without bound (`docs/quirks.md`).
        ///
        /// [`SyscallOp::ResolveDns`](crate::op::SyscallOp::ResolveDns)
        /// calls the system resolver (`getaddrinfo(3)`), which has no
        /// deadline of its own beyond its configuration and asks whatever
        /// the system lists (the hosts file, DNS, LDAP, multicast DNS): a
        /// name server or module that never answers keeps it waiting, and
        /// nothing can stop a lookup once it runs. The blocking pool
        /// promises to take no work that can block indefinitely (P8), so
        /// by default the lookup is refused with
        /// [`ErrorKind::Unsupported`](crate::error::ErrorKind::Unsupported).
        ///
        /// With this flag the pool runs it. A lookup that hangs then holds
        /// one pool worker for as long as it hangs, cancelling it has an
        /// effect only before a worker starts it, and the engine's
        /// teardown waits for it to return. On Windows the completion port
        /// resolves names asynchronously with no flag; the Windows pool
        /// runs `GetAddrInfoExW` on a worker behind this flag.
        const DNS_MAY_BLOCK = 1 << 4;
        /// Q6: a commit may give access without memory behind it
        /// (`docs/quirks.md`).
        ///
        /// [`SyscallOp::VmCommit`](crate::op::SyscallOp::VmCommit)
        /// promises memory: by default it maps every page before it
        /// completes, so a shortage fails the commit. Linux does so with
        /// `MADV_POPULATE_WRITE`, Windows by charging the memory
        /// (`MEM_COMMIT`); macOS, the BSDs, illumos and Redox have no call that
        /// reports the failure, so there a commit is refused with
        /// [`ErrorKind::Unsupported`](crate::error::ErrorKind::Unsupported).
        ///
        /// With this flag a commit only allows access (`mprotect(2)`),
        /// as it is accepted on those systems and done on Linux too:
        /// pages come on first touch, and if memory is short then, the
        /// system handles it (on Linux, the OOM killer may end the
        /// process), not the commit (P10). No effect on Windows.
        const LAZY_COMMIT = 1 << 5;
        /// Q7: file map or unmap may lose granules (`docs/quirks.md`).
        ///
        /// On Linux, a [`MemMap`](crate::op::SyscallOp::MemMap) that meets the
        /// system's limit of mappings (`vm.max_map_count`) fails with
        /// [`ErrorKind::LimitReached`](crate::error::ErrorKind::LimitReached)
        /// and leaves its granules reserved. Telling that apart from a
        /// failure that unmapped them takes a name on the reservation's
        /// mapping (`PR_SET_VMA_ANON_NAME`), which a kernel built without
        /// `CONFIG_ANON_VMA_NAME` cannot give; there, by default, the
        /// pool takes no `MemMap`
        /// ([`ErrorKind::Unsupported`](crate::error::ErrorKind::Unsupported)).
        ///
        /// With this flag such a kernel maps anyway, and a failure there
        /// that may have unmapped the granules loses them for good:
        /// [`Uncertain`](crate::op::FailureEffect::Uncertain), never
        /// mapped again (P10). On Linux the flag has no effect when the
        /// mapping can be named.
        ///
        /// On macOS, the BSDs and illumos, this flag enables fixed
        /// replacement for `MemMap` and `MemUnmap` of regular files in
        /// `KernelOnly` reservations. An error during replacement is
        /// `Uncertain` and poisons the affected granules.
        const MAP_MAY_LOSE_GRANULES = 1 << 6;

        /// Q9: FreeBSD may create or truncate a file before `openat(2)`
        /// fails with `EMFILE`. By default such dispositions are refused.
        ///
        /// With this flag the pool runs these opens, and `EMFILE` completes
        /// with [`FailureEffect::Uncertain`](crate::op::FailureEffect::Uncertain)
        /// (P10). No effect on other systems.
        const OPEN_MAY_MODIFY_AT_FD_LIMIT = 1 << 7;

        /// Q10: FreeBSD can back part of a sparse range before a reservation
        /// fails with `EFBIG`. By default the pool refuses
        /// [`Fallocate(Reserve)`](crate::op::SyscallOp::Fallocate).
        ///
        /// With this flag the pool attempts the reservation and reports
        /// [`Uncertain`](crate::op::FailureEffect::Uncertain) on `EFBIG`
        /// (P10). The flag has no effect on other systems and leaves the
        /// process's signal disposition alone.
        const RESERVE_MAY_ALLOCATE_AT_SIZE_LIMIT = 1 << 8;

        /// Q11: a raw control that can wait may run on the pool
        /// (`docs/quirks.md`).
        ///
        /// [`SyscallOp::RawFcntl`](crate::op::SyscallOp::RawFcntl) runs a
        /// command that cannot wait `Inline`. One that can (`F_SETLKW`,
        /// `F_OFD_SETLKW`, `F_FULLFSYNC`, ...) waits as long as another
        /// holder keeps its lock; a command outside the table and every
        /// [`RawIoctl`](crate::op::SyscallOp::RawIoctl) request are taken
        /// to wait. The blocking pool promises to take no work that can
        /// block indefinitely (P8), so by default they are refused with
        /// [`ErrorKind::Unsupported`](crate::error::ErrorKind::Unsupported).
        ///
        /// With this flag the pool runs them, on a registered target only.
        /// A call that waits holds one pool worker for as long as it
        /// waits, cancelling it has an effect only before a worker starts
        /// it, and the engine's teardown waits for it to return. No effect
        /// on Windows, which has neither call.
        const RAW_CONTROL_MAY_BLOCK = 1 << 9;

        /// Q12: a Unix-domain connect to a path may resolve the path
        /// during `submit` (`docs/quirks.md`).
        ///
        /// io_uring, epoll and kqueue make a connect's first attempt on
        /// the engine thread, and for a
        /// [`UnixAddress`](crate::net::UnixAddress) path the kernel looks
        /// the path up there. A path on a stalled network file system can
        /// hold that lookup without bound, and the engine thread promises
        /// bounded work (P6), so by default a
        /// [`Connect`](crate::op::SyscallOp::Connect) to a path is refused
        /// with [`ErrorKind::Unsupported`](crate::error::ErrorKind::Unsupported)
        /// and returned intact. An abstract name has no path and connects
        /// without the flag.
        ///
        /// With this flag the primary connects to paths too, and a stalled
        /// lookup holds the engine thread inside the call that started
        /// it. No effect on Windows, which connects no Unix-domain socket
        /// yet.
        const UNIX_PATH_CONNECT_MAY_BLOCK = 1 << 10;

        /// Q13: received descriptors may be marked close-on-exec only after
        /// `recvmsg` returns (`docs/quirks.md`).
        ///
        /// macOS and Solaris have no `MSG_CMSG_CLOEXEC`, nor do older illumos
        /// kernels, which charon probes. There, descriptors arrive without
        /// `FD_CLOEXEC` and a concurrent `fork` + `exec` can inherit them
        /// before `fcntl` marks them. A peer that sends more descriptors
        /// than fit in the control buffer may also leave the excess open in
        /// this process. Every received descriptor is promised close-on-exec
        /// (P10), so by default
        /// [`RecvHandles`](crate::op::SyscallOp::RecvHandles) is refused on
        /// these systems with
        /// [`ErrorKind::Unsupported`](crate::error::ErrorKind::Unsupported)
        /// before any message is read.
        ///
        /// With this flag they receive descriptors and mark each
        /// one close-on-exec straight after `recvmsg`. If marking fails,
        /// the receipt is truncated and every delivered descriptor closed.
        /// The local QUIC receive helper also requires this flag on macOS
        /// and closes unexpected rights before returning an error.
        /// No effect on other systems, which receive atomically.
        const RECV_HANDLES_LATE_CLOEXEC = 1 << 11;

        /// **Q14, Winsock socket transfer.** Winsock can create an
        /// inheritable socket in the receiver before it adopts the copy.
        /// A failed transfer can strand the copy until that process exits.
        /// No effect on ordinary handles or other systems.
        const WINDOWS_SOCKET_TRANSFER_MAY_LEAK = 1 << 12;

        /// Q15: a decommit on kqueue systems, illumos and Redox can lose its granules if
        /// replacing
        /// the mapping fails. By default such a decommit is refused.
        ///
        /// With this flag a failed replacement reports an uncertain effect.
        /// Its granules cannot be taken, committed again, or unmapped on
        /// drop. Other systems keep their existing decommit semantics.
        const DECOMMIT_MAY_LOSE_GRANULES = 1 << 13;

        /// Allow Linux io_uring to substitute its largest submission ring
        /// for a request above 32768 entries (P10). The effective in-flight
        /// capacity is still reported by `Engine::capacity`.
        const CLAMP_RING_ENTRIES = 1 << 14;

        /// Allow a copying send if the active backend or a known socket
        /// family cannot send zero-copy (P10). The original buffer stays
        /// held until completion; capacity and other errors never fall back.
        const COPY_ZERO_COPY_SEND = 1 << 15;

        /// Allow a short positional user-space copy of regular files when
        /// Linux `copy_file_range` returns `EXDEV` (P10). Current-position,
        /// direct and append transfers keep their original result.
        const COPY_ACROSS_FILESYSTEMS = 1 << 16;

        /// Allow selected peer-dependent operations on engine-local pool
        /// workers (P8). Running work cannot be interrupted and scope
        /// teardown waits for it; queued work can still be canceled. That
        /// includes `FutexWait`, and on Linux `Splice`, `Tee` and `Spawn` into
        /// a control group: a futex wait nobody wakes, or a group nobody
        /// thaws, holds teardown for ever.
        const POOL_MAY_WAIT = 1 << 17;

        /// Allow [`SyscallOp::MemAdvise`](crate::op::SyscallOp::MemAdvise)
        /// on a buffer that is not whole pages of the size mapping it, for
        /// advice that keeps the bytes (every advice but `DontNeed`): the
        /// range is rounded out to whole pages, so the advice also reaches
        /// the memory beside the buffer in its first and last page (P10).
        /// `DontNeed` still needs [`AdviseVouch`](crate::op::AdviseVouch).
        const MEM_ADVISE_ROUNDS_OUT = 1 << 18;

        /// Allow Windows
        /// [`Advice::DontNeed`](crate::op::Advice::DontNeed) through
        /// `DiscardVirtualMemory` (P10): afterwards each page reads back
        /// as its old bytes or as zero, not always as zero. No effect on
        /// other systems.
        const WINDOWS_DISCARD_MAY_KEEP_BYTES = 1 << 19;

        /// Allow Windows
        /// [`Advice::PopulateRead`](crate::op::Advice::PopulateRead) and
        /// [`Advice::PopulateWrite`](crate::op::Advice::PopulateWrite)
        /// through `PrefetchVirtualMemory` (P10): a hint the system may
        /// carry out in part or not at all without reporting it, so later
        /// accesses can still fault. No effect on other systems.
        const WINDOWS_POPULATE_MAY_FAULT_LATER = 1 << 20;

        /// Allow [`SyscallOp::WatchVnode`](crate::op::SyscallOp::WatchVnode)
        /// on event ports (P10), which report no truncation. They have no
        /// event for [`EXTEND`](crate::op::VnodeEvents::EXTEND) or
        /// [`LINK`](crate::op::VnodeEvents::LINK) either, so a watch that
        /// asks for one is refused; a new link reports `ATTRIB`. No effect on
        /// other systems.
        const WATCH_MISSES_TRUNCATION = 1 << 21;

        /// Allow the `WinApc` backend, which needs alertable waits (P10):
        /// waiting for the engine also runs the asynchronous procedure
        /// calls (`QueueUserAPC`, `ReadFileEx` routines) the application
        /// has queued to the engine's thread. By default a wait leaves them
        /// queued. No effect on other systems.
        const ALERTABLE_WAITS = 1 << 22;

        /// Allow [`scoped_offload`](crate::engine::Engine::scoped_offload)
        /// to run the caller's closures on engine-local pool workers (P8).
        /// Nothing bounds a closure: it can hold a worker for ever, delay
        /// the engine's other work there, and the scope waits for it. By
        /// default the workers refuse closures.
        const OFFLOAD_MAY_BLOCK = 1 << 23;
    }
}

#[cfg(test)]
#[path = "../tests/unit/portable/quirks.rs"]
mod tests;
