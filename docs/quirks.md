# Operating-system quirks and opt-ins

The empty `Config::quirks` preserves the [engine contract](architecture.md#contract).
A backend may decline an operation only before it has effects. Another backend
may take it if it preserves the same guarantees. Degrading a guarantee requires
an explicit opt-in. A system limit normally returns `LimitReached` with
`NoEffect`. A route that can cause damage at the limit needs a separate opt-in.

The catalogue names the threatened promise, gate and verification for each
route. T1 gives up a behavioural guarantee. T2 requires a caller safety
obligation. T3 and T4 also require explicit build configuration.

## Opt-ins

Every opt-in, built or planned. A planned opt-in has no code and no
pinning tests yet; until it lands, its route is refused as described.

| Opt-in | Tier | Gives up | Status |
|---|---|---|---|
| Leak zero-copy buffers a stalled peer never releases (Q1) | T1 | P4 (teardown returns before the kernel's release; buffers leaked, never freed) | `Quirks::LEAK_UNRELEASED_ZERO_COPY` |
| `SignalWait` on Apple systems and OpenBSD, taking the signal with `sigpending` and `sigwait` (Q2) | T1 | P6 (the engine thread blocks if another thread takes the signal first); the sender is not reported | `Quirks::SIGNAL_WAIT_MAY_BLOCK`; both sides verified on macOS |
| NetBSD kernel AIO through a claimed real-time signal (`BsdKernelAio`) | T2 | P10 (the signal becomes dedicated to AIO and ignored for the rest of the process) | `unsafe ProcessControlBlock::claim_aio_signal`; without it the driver does not start. Verified natively on NetBSD 11.1 ([kernel AIO](#kernel-aio)) |
| Darwin POSIX AIO via a claimed process signal (`DarwinPosixAio` on macOS before 26) | T2 | P10 (the signal becomes dedicated to AIO and ignored for the rest of the process) | `unsafe ProcessControlBlock::claim_aio_signal(Signal)`; without it the driver stays inactive when `SIGEV_KEVENT` is unsupported. `SignalWait` rejects collisions with `Busy`. Verified via forced fallback on macOS 27.3 arm64; macOS 15 native check pending ([kernel AIO](#kernel-aio)) |
| `SignalWait` for `Hangup` or `Terminate` on Windows: console close, log-off and shutdown reported, not taken (Q3) | T1 | P10 (the wait reports a signal it cannot take: the process still ends); the console handler's thread parks until it does | `Quirks::CONSOLE_END_NOTIFY_ONLY`; the check for the opt-in is tested on Windows, a real close, log-off or shutdown is not |
| `SignalWait` for `Interrupt` on Windows, where Ctrl-C may be disabled unseen (Q4) | T1 | P10 (a wait accepted for an event the process may never get: it ends only when cancelled) | `Quirks::CONSOLE_INTERRUPT_MAY_NEVER_COME`; the check for the opt-in is tested on Windows, a real Ctrl-C is not |
| `ResolveDns` on the blocking pool, through the system resolver, which may wait without bound (Q5) | T1 | P8 (a worker blocks until the resolver returns; a running lookup cannot be cancelled; teardown waits for it) | `Quirks::DNS_MAY_BLOCK`; built on the Unix pool (with a shared pool, only on `Config::local_workers`), both sides tested on Linux; Windows IOCP needs none (it resolves natively, tested on Windows 11 arm64); the Windows pool resolves behind it through `GetAddrInfoExW` without an `OVERLAPPED`, both sides tested on Windows 11 arm64 (`the_windows_pool_resolves_behind_q5`) |
| `VmCommit` that only allows access, its pages coming on first touch (Q6) | T1 | P10 (a commit that does not secure the memory: a shortage later is the system's to handle, on Linux the OOM killer) | `Quirks::LAZY_COMMIT`; built on the Unix pool, both sides tested on Linux; the only commit on the other Unix systems; Windows needs none (`MEM_COMMIT` charges the memory) |
| FreeBSD `OpenAt` that can create or truncate before failing at the descriptor limit (Q9) | T1 | P10 (a failure at a system limit can modify the file system) | `Quirks::OPEN_MAY_MODIFY_AT_FD_LIMIT`; both sides tested on FreeBSD |
| FreeBSD `Fallocate(Reserve)` that can back part of a sparse range before failing at the file-size limit (Q10) | T1 | P10 (a failure at a system limit can allocate file blocks) | `Quirks::RESERVE_MAY_ALLOCATE_AT_SIZE_LIMIT`; both sides tested on FreeBSD |
| `Connect` to a Unix-domain path on io_uring, epoll and kqueue, the kernel looking the path up during `submit`, and on Windows IOCP, a blocking `connect` during `submit` (Q12) | T1 | P6 (the engine thread waits while a stalled file system holds the lookup, or until a Windows listener's backlog takes the connection) | `Quirks::UNIX_PATH_CONNECT_MAY_BLOCK`; both sides tested on Linux io_uring and epoll, FreeBSD kqueue and macOS arm64 kqueue (`a_path_connect_needs_q12`), and on Windows 11 arm64 IOCP (`a_path_connect_needs_q12` without, `a_unix_stream_binds_a_path_and_connects` with) |
| A copying send in place of `SendZeroCopy` or `SendMsgZeroCopy` where the opcode is missing or the socket family is known to lack it (`AF_UNIX`, `AF_CAN`, `AF_NETLINK`, `AF_ALG`) | T1 | P10 (a copy in place of the requested zero-copy mechanism) | `Quirks::COPY_ZERO_COPY_SEND` |
| Degrading `AF_XDP` zero-copy to copying | T1 | P10 | Refused: `XdpMode` names the one mode to use ([sockets](sockets.md#af_xdp-sockets-linux)) |
| Peer-dependent pool work | T1 | P8 (a local worker may block until the peer acts or the deadline passes; teardown waits for it) | `Quirks::POOL_MAY_WAIT`: Unix pipes, terminals, sockets, registered waiting locks, supported readiness message and handle routes, portable timers, synchronous Windows pipes, Linux `Splice` and `Tee`, `FutexWait` (a wait nobody wakes holds teardown for ever), `PollReady` on Linux, Apple systems and the BSDs, `FenceWait` on Linux, `Spawn` into a Linux control group (a frozen group holds the worker until it thaws), Winsock sockets no completion port holds (`Recv`, `Send`, `Accept`, `Connect`, `SendMsg`, `RecvMsg`, handle frames). `SerialDrain` on Unix terminal devices. Modem-line waits on Linux ([serial devices](#serial-devices)). |
| `RecvHandles` on macOS kqueue, where `MSG_CMSG_CLOEXEC` is missing (Q13) | T1 | P10 (setting `FD_CLOEXEC` via `fcntl` after `recvmsg` leaves a concurrent `fork`+`exec` inheritance window; on control truncation XNU may leave excess descriptors open in the receiver) | `Quirks::RECV_HANDLES_LATE_CLOEXEC`; both sides tested on macOS arm64 |
| `RecvHandles` on Solaris, and on an illumos kernel without `MSG_CMSG_CLOEXEC` (Q13) | T1 | P10 (as macOS) | `Quirks::RECV_HANDLES_LATE_CLOEXEC`. Compiled for Solaris and not run there |
| Winsock socket transfer (Q14) | T1 | P10 (a copy can be inherited before adoption or stranded after an interrupted transfer) | `Quirks::WINDOWS_SOCKET_TRANSFER_MAY_LEAK` on both engines |
| Windows `RecvHandles` | T2 | P1 (the caller vouches for exclusive framing, fresh receiver-owned handles and authentic provider records) | `WinHandleReceive::new` for ordinary handles; `WinHandleReceive::with_sockets` for Q14 |
| Rings over 32768 entries, clamped at the io_uring limit | T1 | P10 (a parameter substituted) | `Quirks::CLAMP_RING_ENTRIES` |
| `CopyFileRange` across file systems, copied through user space | T1 | P10 (a copy the operation does not name) | `Quirks::COPY_ACROSS_FILESYSTEMS` on Linux, positional non-direct and non-append files |
| `MemAdvise` that keeps the bytes on a buffer that is not whole pages of the size mapping it (base or huge), the range rounded out to the pages it touches | T1 | P10 (advice reaches the memory beside the buffer in its first and last page) | `Quirks::MEM_ADVISE_ROUNDS_OUT`; tested on Linux io_uring, epoll and pool, macOS kqueue and pool (`rounded_advice_keeps_both_halves_of_the_page`), on a hugetlb slab on every Linux primary (`rounded_advice_covers_the_whole_huge_page`, with the vouched `DontNeed`; needs `vm.nr_hugepages`) and Windows (`windows_discard_and_populate_take_their_opt_ins`) |
| Windows `MemAdvise(DontNeed)` through `DiscardVirtualMemory` | T1 | P10 (the pages read back as their old bytes or as zero, not as zero) | `Quirks::WINDOWS_DISCARD_MAY_KEEP_BYTES`; both sides tested on Windows 11 arm64 (`windows_prefetch_preserves_bytes_and_refuses_invalid_advice` without, `windows_discard_and_populate_take_their_opt_ins` with) |
| Windows `MemAdvise(PopulateRead)` and `MemAdvise(PopulateWrite)` through `PrefetchVirtualMemory` | T1 | P10 (a hint that can fail in whole or in part without a report, so later accesses can still fault) | `Quirks::WINDOWS_POPULATE_MAY_FAULT_LATER`; both sides tested on Windows 11 arm64, as the row above |
| `WatchVnode` on event ports, which report no truncation | T1 | P10 | `Quirks::WATCH_MISSES_TRUNCATION` ([file events](#file-events-on-event-ports)) |
| Alertable I/O on Windows (`WinApc`, Q16) | T1 | P10 (waiting for the engine also runs the asynchronous procedure calls the application queued to its thread) | `Quirks::ALERTABLE_WAITS`; both sides tested on Windows 11 arm64 and Windows Server 2025 x86_64 (`application_apcs_run_only_behind_the_opt_in`) |
| A caller's blocking closures on the engine's own workers (`Engine::scoped_offload`, `Engine::offload`) | T1 | P8 (nothing bounds a closure: it can hold a worker for ever, delay the engine's other work there, and the scope and teardown wait for it) | `Quirks::OFFLOAD_MAY_BLOCK`; both sides tested on every primary (`an_offload_scope_needs_its_opt_in_and_local_workers`, `a_refused_offload_returns_the_closure`), the borrows under Miri (`offload::tests`) |
| A caller's closures on the threads of rayon's global pool (`Engine::scoped_offload`, `Engine::offload`, `rayon` feature) | T1 | P8 (nothing bounds a closure: closures can hold all but one of the threads, which delays the `CpuBound` work of every engine and the program's own use of rayon) | `ProcessControlBlock::with_rayon_offload`, for every engine on the block; an engine that itself runs on a rayon thread refuses them; both sides tested on every primary (`rayon_offload_needs_its_opt_in`, `rayon_runs_an_offload`), the limit under Miri (`offload::tests`) |
| `VmDecommit` by fixed replacement on kqueue systems, illumos and Redox (Q15) | T1 | P10 (failed replacement can lose the mapping) | `Quirks::DECOMMIT_MAY_LOSE_GRANULES`; the uncertain range is poisoned |
| `MemMap` into a reservation the CPU loads from and stores to | T2 | P1 (another mapping may write the file's pages under a live reference, a truncation take them away: `SIGBUS` on a load; the caller vouches neither happens, and for a writable view that nothing else reads them) | `vm::Vouch` (an `unsafe fn`) on `SyscallOp::MemMap`, into a `ReadWrite` reservation (readable and writable) or a `ReadOnly` one (read-only, no seals asked); the file must be a regular file reaching the range; populated for reading only (holes stay holes, so a store into one on a full filesystem raises `SIGBUS`, which the word does not cover); without it, `InvalidInput` as before. Built on Linux (pool), tested on every Linux primary; obligation proven sufficient for the granule table by `granules_are_backed_only_as_their_access_allows` |
| `MemMap` into a CPU-visible reservation on kqueue systems and illumos, every page wired with `mlock(2)` until unmap | T2 | P1 (as the Linux `vm::Vouch` row: the caller vouches no other mapping writes the pages and no truncation takes them away) | `vm::Vouch` with `Quirks::MAP_MAY_LOSE_GRANULES` on macOS, FreeBSD, DragonFly and illumos; a refused wiring reports `LimitReached`, or `PermissionDenied` without the privilege, and restores the reservation |
| File map or unmap with ambiguous replacement failure ([Q7](#q7-file-map-or-unmap-may-lose-granules)) | T1 | P10 (a failed replacement can lose the mapping) | `Quirks::MAP_MAY_LOSE_GRANULES`. The uncertain range is poisoned |
| A span of a `KernelOnly` reservation lent to a device | T2 | P1 (a device may still use the span after its granules change, or fault on a page a truncation took away; the caller vouches that the device has finished before the lease drops and that the file neither changes nor shrinks) | `Reservation::lend` (an `unsafe fn`); a leaked lease leaves the file mapped |
| `MemAdvise(DontNeed)` on a buffer that is not whole pages, the range rounded out to the pages it touches | T2 | P1 (empties memory beside the buffer; the caller vouches it is theirs) | `op::AdviseVouch` (an `unsafe fn`) on `SyscallOp::MemAdvise`; tested on Linux io_uring, epoll and pool (`vouched_dont_need_empties_the_whole_page`); on Windows behind `Quirks::WINDOWS_DISCARD_MAY_KEEP_BYTES` as well; range proven by `page_span_covers_the_buffer_in_whole_pages` |
| `MemAdvise(DontNeed)` on a pinned slab, and `register_slab` while one is in flight | T2 | P10 and the slab's pinned state (fixed transfers use the old pages, not what the buffer shows; the caller vouches it no longer needs them) | `op::AdviseVouch`; tested on Linux io_uring (`vouched_dont_need_runs_on_pinned_slabs`) |
| `RawFcntl` with a command in charon's per-system table | T2 | P1 (memory a pointer argument names is the caller's to keep valid until the terminal completion; direction and size checked against the table at submit) | `FcntlCall::pointer` (an `unsafe fn`; void and integer arguments are safe) on `SyscallOp::RawFcntl`; commands that change engine state refused with `InvalidInput`. Built on Unix: `Inline` on any target, the pool on registered targets only; tested on every Linux primary (`raw_fcntl`); the table check proven by `admitted_calls_fit_the_table` |
| `RawFcntl` with a command that can wait (`F_SETLKW`, `F_OFD_SETLKW`, `F_FULLFSYNC`, any command outside the table) and `RawIoctl` on the blocking pool (Q11) | T1 | P8 (a worker blocks until another holder releases its lock; a running command cannot be cancelled; teardown waits for it) | `Quirks::RAW_CONTROL_MAY_BLOCK`; built on the Unix pool (with a shared pool, only on `Config::local_workers`), registered targets only; both sides tested on Linux (`commands_that_can_wait_need_the_opt_in`) |
| `RawFcntl` with a command charon does not know | T3 | P1, unverified: the command's use of its argument | `charon::hazmat::unchecked_fcntl` (`unsafe`, `--cfg charon_hazmat`); taken to wait, so pool only behind Q11, on a registered target; tested on every Linux primary (`hazmat`) |
| `RawIoctl` on a registered socket or file | T3 | P1, unverified: the driver touches only the memory the request names and keeps no pointer; engine-owned state (`FIONBIO`) left alone is the caller's obligation | `charon::hazmat::ioctl` (`unsafe`, `--cfg charon_hazmat`) on `SyscallOp::RawIoctl`; pool only behind Q11, on a registered target; built on Unix, tested on every Linux primary (`hazmat`) |
| `DeviceIoControl` on an IOCP-associated overlapped disk handle | T3 | P1, unverified: the driver obeys the buffered control and terminal IOCP contracts, and aliases leave completion mode and the outstanding request alone | `charon::hazmat::device_io_control` (`unsafe`, `--cfg charon_hazmat`), `FSCTL_GET_COMPRESSION` only. See [raw controls](options.md#raw-controls) and [native runs](native-runs.md). |
| `RawUringCmd` (`IORING_OP_URING_CMD`) | T3 | P1, unverified: the driver touches only the memory the command names, and none after it completes | `charon::hazmat::uring_cmd` or `uring_cmd128` (`unsafe`, `--cfg charon_hazmat`) on `SyscallOp::RawUringCmd`: 16 or 80 command bytes, plus an optional writable, fully initialised buffer held until terminal completion. Wide commands require probed mixed-width io_uring support. Both are exercised by native `SOCKET_URING_OP_SIOCINQ` test fixtures. |

The partial-page `DontNeed` case is T2 because it zeroes memory charon
does not own, which may be a live Rust value. The pinned-slab case is T2
as well, although no memory is freed early: pinning says the pages are
needed, and `DontNeed` says they are not, so the request contradicts a
state the caller set up through the type system, and only the caller can
say which one holds.

## Linux native AIO

The `LinuxLibaio` secondary runs only `ReadDirect` and `WriteDirect` on
registered regular files opened with `O_DIRECT`. It shares the active
io_uring or epoll primary's eventfd and does not create a worker or wait
thread. Block devices, vectored direct I/O, and buffered files are refused
by this route; the router can use another active backend. A failed
`io_setup` probe leaves native AIO inactive. The Linux kernel tests in
`tests/kernel/linux/engine/libaio.rs` cover direct reads and writes, EOF,
cancellation races, borrowed/buffered/pipe fallback, `detach`/`adopt`,
`io_uring` coexistence, capacity clamping, multi-op batches, saturation, and
teardown.

## Kernel AIO

The `BsdKernelAio` (FreeBSD and NetBSD) and `DarwinPosixAio` (macOS 26 and later)
secondaries share one driver. On FreeBSD it submits `aio_read`, `aio_write`,
`aio_readv`, `aio_writev` (for `ReadvDirect` and `WritevDirect`, probed by
`dlsym` and descriptor -1 and bounded by `MAX_IOV` and `_SC_IOV_MAX`), and
`aio_fsync` with `SIGEV_KEVENT` naming its own kqueue, and the kqueue
primary watches that queue with a level `EVFILT_READ`. The kernel's
one-shot `EVFILT_AIO` event carries the `aiocb` address as its identifier
and the engine slot as `udata`; both are checked before the slot is
released. FreeBSD finds a job by its `aiocb` address, so `aio_error` and
`aio_return` run on the control block in its slot, and `aio_return` runs
exactly once. A canceled request still posts its event, with `ECANCELED`,
so the slot keeps the control block, `iovec` table, buffers and descriptor
until then. Grouped submission via `lio_listio(LIO_NOWAIT)` with
`EVFILT_LIO` was evaluated and not used: on macOS 27.3 `EVFILT_LIO` consumes
every job in the batch and reports only the last item's `(errno, bytes)` in
`kevent64_s.ext[0..2]` (losing individual byte counts), and on FreeBSD it
adds head-of-line blocking and partial-admission ambiguity.

`pwrite` ignores the offset on an `O_APPEND` descriptor; such writes, and
stream-position transfers, are declined to the pool, which keeps the
position semantics. `EAGAIN` at submission (`vfs.aio.max_aio_queue_per_proc`,
256 by default and shared by every engine in the process) is `Busy`, and
`EOPNOTSUPP` (a type needing `vfs.aio.enable_unsafe`) declines. NetBSD has no `SIGEV_KEVENT` and gives `EVFILT_AIO` no filter
operations, so there each request raises the real-time signal claimed
with the unsafe `ProcessControlBlock::claim_aio_signal` (T2), whose
disposition becomes `SIG_IGN`. The driver's kqueue watches it with
`EVFILT_SIGNAL`, which NetBSD 11.1 reports even for an ignored signal
(native probe), plus an `EVFILT_USER` trigger fired after `aio_cancel`.
Each drain empties that queue, then completes every request `aio_error`
no longer reports in progress; a completion after the scan raises the
signal again. The caller keeps the signal from handlers, waiters and
senders for the rest of the process; one stray signal only causes an
extra scan, but a waiter could consume the wakeups. Without a claim the
driver does not start, and file I/O stays on the pool. The shared
`kernel_aio` tests pass on NetBSD 11.1 amd64 FFS in both profiles, and
30 repeats in release. The shared kernel AIO tests in
`tests/kernel/kqueue/engine/kernel_aio.rs`, and every shared engine test
on a kqueue + AIO engine, ran on FreeBSD 15.1 amd64 with
`TMPDIR` on ZFS and on UFS, in both profiles.

XNU reports completion differently under `SIGEV_KEVENT`. It consumes the job
while reporting the event and puts the errno and result in `ext[0]` and
`ext[1]`, so the AIO queue is drained only with `kevent64` and `aio_return`
is never called. A kqueue's event ABI is fixed by its first use, which is
why the AIO queue is separate from the primary. XNU before macOS 26 refuses
`SIGEV_KEVENT` with `EINVAL`, and it checks the sigevent before the
descriptor, so the driver probes with descriptor -1 and a nonnull buffer.
`EBADF` activates `SIGEV_KEVENT`; `EINVAL` falls back to `SIGEV_SIGNAL` if
the process claimed a standard signal with the unsafe
`ProcessControlBlock::claim_aio_signal(Signal)` (T2), or leaves file I/O on
the pool if no signal is claimed. Neither probe queues a request. Under the
`SIGEV_SIGNAL` fallback, the driver watches the claimed ignored signal with
`EVFILT_SIGNAL` and an `EVFILT_USER` cancellation trigger using `kevent`,
reaps finished requests with `aio_error` and `aio_return`, and forwards
cancellation through `aio_cancel` plus `EVFILT_USER`; `SignalWait` refuses
any set containing the claimed signal with `Busy`. Under `SIGEV_KEVENT` on
macOS 27.3, `aio_cancel` can return `AIO_CANCELED` without posting
`EVFILT_AIO`, so Darwin leaves submitted requests in flight after
cancellation is requested and reports the normal outcome, retaining the
buffers and descriptor until that event. `aio_readv` and `aio_writev` are
probed separately by `dlsym` and descriptor -1; where absent (macOS before
26, NetBSD), `ReadvDirect` and `WritevDirect` decline to the pool.
`kern.aioprocmax` caps a process's requests, and `EAGAIN` beyond it is
`Busy`. Native macOS 27.3 arm64 verification covers both `SIGEV_KEVENT` and
the forced `SIGEV_SIGNAL` fallback in debug and release; natural macOS 15
verification remains open in the
[native checklist](native-kernel-verification.md). See
[XNU `kern_aio.c`](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.1.9/bsd/kern/kern_aio.c).

## Windows IoRing

The `WinIoRing` secondary loads the IoRing API at engine startup
(`api-ms-win-core-ioring-l1-1-0.dll` from `System32`, with `kernel32` for
`BuildIoRingWriteFile`), so the binary still loads on Windows without it;
there the probe fails and IOCP keeps every route. The ring's completion
event wakes the engine through a thread-pool wait that posts the dedicated
IoRing completion key (`IORING_KEY`) to the IOCP port, so collections drain
IoRing only when it rang (or has unsubmitted entries).

Windows Server 2025 (build 26100, IoRing version 4) showed three
conflicts with the IOCP route:

| Behaviour | Effect | Default | Alternative |
|---|---|---|---|
| A read or write on a handle associated with a completion port fails with `E_INVALIDARG` (`0x80070057`), also through `IORING_REF_REGISTERED` | IoRing cannot serve a file IOCP serves | `register` associates; IoRing declines | `Engine::register_for_ioring` leaves an overlapped disk file unassociated: IoRing takes its positioned transfers, the pool every other kind |
| A flush runs to completion inside `SubmitIoRing` (400–600 ms with 512 MiB dirty) | Submitting would block the engine thread | `FsSync` never uses IoRing | none |
| On a synchronous handle, reads complete inside `SubmitIoRing` | Same | `register_for_ioring` registers it normally | none |

The opt-in keeps P1–P10: the pool runs the opted-in file's other kinds
with an `OVERLAPPED` and an event it waits on. The file loses the IOCP
routes for those kinds, `ReadvDirect` and `WritevDirect` included. A
parcel adopted by another engine is associated there again.

`BuildIoRingRegisterBuffers` replaces the ring's entire registered-buffer
table in one queued entry. `Engine::register_slab` appends the new slab
and re-registers the full list, refusing with `ErrorKind::Busy` before
submission whenever an IoRing transfer is in flight (so in-flight entries
never observe a replaced table) or `Config::registered_buffers` is full.
Positioned transfers (`Read`, `Write`, `ReadDirect`, `WriteDirect`) whose
buffer lies inside a registered slab lower to `IORING_REF_REGISTERED`;
other buffers stay on `IORING_REF_RAW`.

A storage-only wait directly on `SetIoRingCompletionEvent` without IOCP
was evaluated on Windows 11 ARM64 (build 26200, IoRing version 4,
virtualised QEMU NVMe): 64 KiB unbuffered writes returned from
`SubmitIoRing` asynchronously (~8 µs submit vs ~60 µs total), unlike the
earlier emulated disk, but waiting directly with `WaitForSingleObject`
saved only 1–4 µs/op on 4 KiB unbuffered reads (where IOCP remained
faster: 48.5 vs 59.1 µs/op at QD=1, 19.9 vs 21.0 µs/op at QD=16) and
showed no gain at 64 KiB QD=16 (`IoRing` via IOCP thread-pool wait
reached 2.70 GB/s vs 2.61 GB/s direct event wait and 2.44 GB/s IOCP).
`WinIoRing` therefore stays a secondary beside IOCP rather than
duplicating wait/wakeup plumbing for four opcodes; bare-metal NVMe
re-measurement remains open in the
[native checklist](native-kernel-verification.md).
`tests/kernel/windows/engine/ioring.rs` covers transfers, registered
buffers (lowering, replacement, and refusal before submission), direct
I/O, EOF, queue exhaustion, the pool's share, ordinary registration,
declines, cancellation, teardown and a task waiting in `Readiness`.

## Windows RIO

The `WinRio` secondary reads the RIO function table at engine startup
(`SIO_GET_MULTIPLE_EXTENSION_FUNCTION_POINTER` on a temporary socket) and
creates one completion queue that posts to the IOCP primary's port with
the dedicated RIO completion key (`RIO_KEY`), so collections drain RIO and
re-arm `RIONotify` only when RIO rang (or has unarmed in-flight work). It serves
only sockets registered with `Engine::register_for_rio`: IPv4 or IPv6 TCP
streams and UDP datagrams created with `WSA_FLAG_REGISTERED_IO`. `AcceptEx`
on a flagged IP TCP listener (detected via a non-mutating zero-byte
`MSG_PEEK` `recv` returning `WSAENOTSOCK` instead of `WSAENOTCONN`) accepts
into a flagged socket ready for `register_for_rio`.

Windows Server 2025 (build 26100) showed these conflicts with the IOCP
route:

| Behaviour | Effect | Default | Alternative |
|---|---|---|---|
| A socket needs `WSA_FLAG_REGISTERED_IO` for a request queue (`WSAEOPNOTSUPP` without it), and with it `WSASend`, `WSARecv` and `send` fail with `WSAENOTSOCK`. `ConnectEx`, `setsockopt` and `shutdown` still work | One socket cannot use both routes | `register` keeps every socket on IOCP | `register_for_rio`: RIO serves `Send`, `Recv`, `SendMsg` and `RecvMsg`; IOCP, `Inline` and the pool serve `Connect`, `Shutdown`, `SetOption` and `Bind`; every other kind is `Unsupported` before any syscall |
| A request queue cannot be replaced or removed (a second one fails with `WSAEFAULT`); a queue whose completion queue closed still accepts sends and loses their completions | The socket cannot go back to IOCP or move to another engine | — | `unregister` and `detach` are `Unsupported`; `unregister_rio` closes the socket |
| A pending receive ignores `CancelIoEx` (`ERROR_NOT_FOUND`) and `shutdown(SD_BOTH)`; only `closesocket` ends it (`WSAECONNABORTED` on TCP, `WSA_OPERATION_ABORTED` on UDP) | No request can be cancelled alone | — | Any cancel of a RIO operation (explicit, a dropped task future, teardown) closes the socket; the cancelled operation ends `Canceled`, its siblings with `ConnectionAborted` (TCP) or `Canceled` (UDP), and the id goes stale. Deadlines and kernel links, which cancel elsewhere, do not exist on Windows |
| On loopback a send completes only once the peer reads, about 1 s later with an idle peer | Completion order follows the peer | — | none |

The opt-in keeps P1–P10 for the kinds it serves; the cost is the
lifetime above. Payload buffers must lie in a slab registered with
`Engine::register_slab`; others are `Unsupported`. `RIOSendEx` and
`RIOReceiveEx` support at most one payload slice (Windows fixes
`MaxSendDataBuffers` and `MaxReceiveDataBuffers` at 1; multi-slice
messages are `Unsupported`) and use driver-owned registered metadata
buffers (separate `RIO_BUFFERID`s for sends and receives) with the RIO
`usize`-length-prefixed control buffer layout. A send reserves its
whole slab registration: it is `Busy` while any receive or send is
outstanding on that slab, and a receive on a disjoint slice is `Busy`
while a send is outstanding; use separate registered slabs for concurrent
sends and receives. Each socket's request queue holds
`Config::rio_queue_depth` (default 4) receives and sends; past that, or
when the completion queue has no room for another socket, the result is
`Busy`. Each socket takes `2 * Config::rio_queue_depth` of the completion
queue's entries, which number twice the engine's capacity. A closed
socket's entries come back shortly after the close, not at once: on Server
2025 a registration right after a close was `Busy` in 6 of 400 rounds, for
at most four thread yields. While a `Connect` holds the socket, a cancel
closes it only once the connect ends. `WinRio` does not advertise
`RecvZeroCopy`: `RIOReceive` avoids per-I/O page-locking and IRPs, but
Winsock/AFD still copies from NDIS buffers into the registered user
buffer rather than guaranteeing NIC-to-user zero-copy receive (P10).
`tests/kernel/windows/engine/rio.rs` covers TCP and UDP transfers,
flagged `AcceptEx` handoff, configurable queue depth, disjoint slices and
separate registrations, `IP_PKTINFO` control data, empty and truncated
datagrams (`WSAEMSGSIZE` + `MSG_TRUNC`), refusals, a full request queue,
a full completion queue and its room coming back, cancel and unregister
closing the socket, connecting after registration, and teardown. See
[RIOSend](https://learn.microsoft.com/en-us/windows/win32/api/mswsock/nc-mswsock-lpfn_riosend)
and
[RIOCreateCompletionQueue](https://learn.microsoft.com/en-us/windows/win32/api/mswsock/nc-mswsock-lpfn_riocreatecompletionqueue).

## Copying sends and peer-dependent pool work

A zero-copy send prefers its native route. With the copying gate, a probed
missing opcode, a known unsupported Linux socket family, or a driver's
side-effect-free decline permits the corresponding `Send` or `SendMsg`.
The original operation owns the buffers through the one terminal event.
A rejection, capacity limit or error from accepted kernel work is never
retried. Linked native chains retain their native mechanism requirements.

The waiting gate reserves the ordinary engine slot and queues work only to
engine-local workers. A running job can outlive cancellation, so it reports
its real result. A withdrawn queued job reports cancellation. Teardown
drains and joins the workers, which may require the peer to act. A queued
timer uses the deadline calculated at submission rather than restarting
its duration on a worker. Unix readiness message paths reuse their normal
transport validation and metadata decoding, including the separate late
close-on-exec gate for Darwin descriptor receipt. Waiting locks require
registered descriptors; synchronous Windows pipe transfers require a proven
pipe and synchronous mode without an engine IOCP attachment. Winsock peers
require a registered socket without a port attachment: stream calls block in
the call or in `WSAPoll`, datagram messages wait on the worker's event, and
handle frames check the `AF_UNIX` peer at submission, keep Q14 for sockets and
the ownership vouch for a receive (T2). The pool continues to refuse
multishot streams, linked deadlines and modem-line waits outside Linux.

## Q1: a zero-copy send's buffer is released by the peer

The io_uring result may precede the notification that releases the buffer.
A stalled TCP peer can delay that notification indefinitely. The send occupies
a slot throughout. Cancel after the result leaves the final byte count intact.

| Choice | Behaviour | Cost |
|---|---|---|
| Wait (default) | Teardown waits for the notification, however long the peer takes | `Engine::scope` can block for as long as the peer stalls |
| `Quirks::LEAK_UNRELEASED_ZERO_COPY` | Once every operation still in flight is such a send, teardown waits at most `Config::release_grace` (default 5 s), then leaks them and returns | The leaked buffers are never freed (up to `capacity` × buffer size per teardown) |

The grace starts only when all remaining operations await release. Leaked
slab slices keep their mapping alive. Rings without timed waits
(`IORING_FEAT_EXT_ARG`) refuse the operation. Linux tests cover a stalled
peer, default teardown, grace expiry and teardown immediately after release.
`a_leaked_slice_keeps_the_mapping` checks the slab lifetime.

## Q2: signal waits on Apple systems

Apple kqueue reports signal delivery without consuming it. A competing
waiter can consume a pending signal between `sigpending` and `sigwait`,
blocking the engine. Assign one waiter per signal when opting in.

OpenBSD has no `sigtimedwait`, so its kqueue driver takes signals the same
way behind the same opt-in and refuses `SignalWait` without it. The 10 ms
recheck answers an Apple gap (`pthread_kill` does not wake kqueue) and is
not applied there. OpenBSD's route passes the native signal tests on an
OpenBSD 8.0 snapshot.

XNU keeps a signal that every thread blocks with the first thread of the
process, and `sigpending` reports only what the calling thread has. An
engine on another thread therefore sends itself the signal and takes one
with `sigwait`, which searches all threads in order: if its own is still
pending, it took one of the process. It does so when a wait starts and
when kqueue reports the signal. `sigwait` can also take a signal that was
sent to another thread. One sent to the engine's thread at that moment
merges with the engine's own and is lost.

| Choice | Behaviour | Cost |
|---|---|---|
| Refuse (default) | `SignalWait` on Apple systems is `Unsupported` (the coverage matrix shows `R T1`) | No signal waits there |
| `Quirks::SIGNAL_WAIT_MAY_BLOCK` | The kqueue driver takes the first pending signal of the set with `sigwait`. While waits are active the driver rechecks pending signals every 10 ms during direct waits and executor readiness waits. | Periodic wakeups while an opted-in wait is pending. Another thread taking the signal can make `sigwait` block. A signal to the engine's own thread can be lost as a wait starts. No sender reported. |

Native macOS tests cover rejection, process-directed delivery without sender
information to an engine on the main thread and on another, before and
during a wait (`tests/process/unix/sigterm.rs`), and thread-directed wakeups
(`a_thread_directed_signal_completes_a_blocking_wait`,
`readiness_rechecks_thread_directed_signals`).

## Q3: console close, log-off and shutdown on Windows

Windows close and shutdown events can terminate the process despite a
successful wait. Log-off and shutdown both map to `Terminate`. Blocking
these events alone has no effect. An armed wait enables process-wide handling.

| Choice | Behaviour | Cost |
|---|---|---|
| Refuse (default) | A wait whose set has `Hangup` or `Terminate` is `Unsupported` on Windows (the coverage matrix shows `N T1`: `Quit` is native; `Interrupt` needs Q4), and charon's handler leaves these events to the default | No notice of close, log-off or shutdown |
| `Quirks::CONSOLE_END_NOTIFY_ONLY` | The wait is accepted. While one is in flight, charon's handler marks the signal pending and wakes the engines. For close and shutdown it then parks its thread, so the process has until the grace runs out, or until it exits by itself, to act on it; for log-off it returns `FALSE` to the default handler | Close and shutdown are reported, not taken: the process ends regardless, and the handler's thread never returns. One engine's armed wait arms the handler for the whole process |

A mixed set requires every applicable opt-in. The handler and operating
system grace periods still need native Windows testing.

## Q4: Ctrl-C waits on Windows

Windows can suppress Ctrl-C through console input mode, an inherited
ignore attribute, or a debugger. Ctrl-Break maps to `Quit` and remains
available. Blocking `Interrupt` still installs handler behaviour that can
consume Ctrl-C even when the wait is refused.

| Choice | Behaviour | Cost |
|---|---|---|
| Refuse (default) | A wait whose set has `Interrupt` is `Unsupported` on Windows; a set mixing it with `Quit` is refused as a whole | No Ctrl-C waits; `Quit` (Ctrl-Break) waits work |
| `Quirks::CONSOLE_INTERRUPT_MAY_NEVER_COME` | The wait is accepted and takes Ctrl-C when it comes | The wait may never end, without notice; bound it with a `Timeout` beside it and cancel the one that loses |

The console model is tested independently. Native Windows verification of
the suppression cases remains open.

## Q5: name lookups may wait without bound

On Unix the system resolver runs synchronously on a worker and may wait
indefinitely. Cancellation can prevent a queued lookup from starting.
Windows IOCP uses `GetAddrInfoExW` with a 30-second provider wait.
A lookup the provider aborts without an engine cancellation fails with
`TimedOut`, keeping Winsock's code. A resolver that never answers does not
reach that wait: on Windows Server 2025 (26100) x64 the DNS client gives up
after about 12 seconds with `WSAHOST_NOT_FOUND`, which completes as
`NotFound` (`engine::windows_tests::an_unanswered_lookup_fails_before_the_provider_wait`).
The code Winsock delivers when the provider wait itself expires is
unobserved. Cancellation of a pending lookup discards its result when the completion
packet arrives. Teardown drains that packet before releasing the lookup record.
Winsock's optional cancellation handle expires at callback entry, so Charon
leaves it unset.

| Choice | Behaviour | Cost |
|---|---|---|
| Refuse (default) | No backend takes `ResolveDns`: it is `Unsupported`, returned intact | No name lookups through the engine |
| `Quirks::DNS_MAY_BLOCK` | The pool runs the lookup on a worker and completes it with the number of addresses found; `AddrBuf` keeps up to `AddrBuf::CAPACITY` (16), in the resolver's order, and reports how many there were | A hung lookup holds a worker, cannot be stopped once running, and holds up teardown |

Missing names or addresses for the requested family map to `NotFound`,
temporary failures to `TryAgain`. `EAI_SYSTEM` preserves errno. Linux tests
cover default refusal, numeric addresses, localhost and failed buffer reuse.
`addresses_are_kept_in_order_and_all_counted` proves truncation bookkeeping.
A hung resolver remains untested. Workers shared through
`ProcessControlBlock::with_shared_pool` never run lookups: a hung one
would hold a worker that engines without the opt-in rely on. With the flag
an engine runs them on its own workers (`Config::local_workers`,
`Config::elastic_workers`), and declines them without (`work_that_may_wait_needs_local_workers`).

## Q6: a commit may give access without memory

Linux can populate writable pages and report allocation failure. On
the other Unix systems the pool can grant access only. Windows charges
the commit through `MEM_COMMIT`.

| Choice | Behaviour | Cost |
|---|---|---|
| Populate (default) | Linux: `mprotect`, then `MADV_POPULATE_WRITE` (Linux 5.14), which maps every page and reports a shortage as `ENOMEM` (`ErrorKind::OutOfMemory`); a failed commit takes the access back and frees what it mapped: `NoEffect` if that worked, `Uncertain` if not. Before 5.14 the advice is unknown: the pool probes for it once at start-up (a call for zero bytes, which the kernel still checks) and without it refuses the commit at submit (`Unsupported`). The other Unix systems have no call that maps pages and reports the failure, so there a commit is refused (`Unsupported`) | Every page is mapped (and zeroed) during the commit, on a pool worker |
| `Quirks::LAZY_COMMIT` | `mprotect` only: the commit completes once access is allowed | A shortage at first touch is the system's to handle |

Linux decommit first removes access, then discards pages. Partial ranges
can increase the mapping count. Strict overcommit may retain charge until
unmap. Kqueue systems and Redox refuse decommit by default because their discard
hint can retain data. Q15 covers decommit by replacement. Tests cover Linux
residency and advice probing, lazy commitment, and buffer transfers. Memory exhaustion
and strict-overcommit accounting remain unverified.

## Limits

Kernel limits charon reports by default instead of working around. Each
one's opt-in, when it lands, is listed under "Opt-ins" above; the text
below is today's behaviour.

### Descriptors

At the process's limit of descriptors (`RLIMIT_NOFILE`, `EMFILE`) or the
system's (`fs.file-max`, `ENFILE` on Linux), an operation that creates one
fails with `LimitReached` and `NoEffect` by default. An operation whose
backend keeps a duplicate of its target
(the pool, readiness pollers, io_uring for a directory) meets the limit
at `submit` and comes back rejected with `LimitReached`, intact. Pinned by `tests/process/portable/limits.rs` on each primary.

**Q9 (FreeBSD).** `openat` allocates the file structure, looks up or
creates the file, and truncates it if requested before installing the
descriptor. When installation fails with `EMFILE`, the change can survive.
By default `OpenAt` refuses dispositions that create or truncate, with
`Unsupported` and the operation intact. With
`Quirks::OPEN_MAY_MODIFY_AT_FD_LIMIT`, the pool accepts those dispositions
and reports `LimitReached` with `Uncertain` on `EMFILE` (P10).
`OpenExisting` remains available. `tests/process/portable/limits.rs` checks default refusal
and an opted-in creation that survives `EMFILE` on FreeBSD. [FreeBSD `openatfp`](https://cgit.freebsd.org/src/tree/sys/kern/vfs_syscalls.c?h=releng/15.1#n1163)

### Commits

A `VmCommit` past the data limit (`RLIMIT_DATA`) or the limit of
mappings, and a `VmDecommit` at the limit of mappings, fail with
`LimitReached` and `NoEffect`: `mprotect` may stop part-way through a
range, and the worker sets the whole range back before reporting. No opt-in: nothing is lost. Pinned by `tests/process/portable/limits.rs`
on each primary (the data limit; the limit of mappings is not
reachable here).

### Locked memory

A `SendZeroCopy` past the locked-memory limit (`RLIMIT_MEMLOCK`, unless
the process has `CAP_IPC_LOCK`) fails with `LimitReached` and
`NoEffect`, nothing sent; `Engine::register_slab` returns
`LimitReached` with nothing pinned. No opt-in: nothing is
lost. Pinned by `tests/process/portable/limits.rs` on io_uring.

Linux 6.8 can complete `SendMsgZeroCopy` at a zero locked-memory limit.
It does not charge `SENDMSG_ZC` in the same path as `SEND_ZC`. Kernels
that refuse a message with `ENOMEM` report `OutOfMemory` and preserve
the raw errno, since it can also indicate allocation failure.
[Linux 6.8 io_uring network paths](https://github.com/torvalds/linux/blob/v6.8/io_uring/net.c)

### File size

At the file-size limit (`RLIMIT_FSIZE`, or the file system's maximum), a
`Write`, `CopyFileRange` or `Splice` into a file that crosses the limit
can complete short at the limit (`Completed(n)`). FreeBSD ZFS can instead
refuse the whole write with `EFBIG`, and NetBSD FFS and DragonFly HAMMER2
do (native NetBSD 11.1 and DragonFly 6.4.2 `tests/process/unix/limits.rs`). A transfer starting at or past
it, or a `Fallocate` reaching past it, fails with `EFBIG`
(`ERROR_FILE_TOO_LARGE` on Windows), which maps to `LimitReached` with
`NoEffect` by default. FreeBSD reservations require the opt-in below. On Unix the kernel also raises `SIGXFSZ` at `RLIMIT_FSIZE`,
and its default action ends the process.

- **Default:** charon leaves `SIGXFSZ` alone. Where the kernel raises it
  the process ends. Observed on Linux 7.3: every such `Write`, `Fallocate`
  and `CopyFileRange` on the epoll and pool primaries, and `CopyFileRange` behind io_uring (it runs
  on the pool); io_uring's own `Write`, `Fallocate` and `Splice` fail with
  `LimitReached` and nothing ends the process. That split is the kernel's,
  not a promise.
- **Opt-in:** `ProcessControlBlock::ignore_file_size_signal(&'static self)`
  sets `SIGXFSZ` to `SIG_IGN` if its action is `SIG_DFL` (a handler the
  process installed stays). Limit failures return `LimitReached` with
  `NoEffect` by default. The cost: the action belongs to the
  process and is inherited across `fork` and `exec`, so programs it
  starts afterwards get `EFBIG` at their limit instead of ending.
  The action is read on every call, never cached; reading and setting
  are two calls, so a handler another thread installs between them is
  replaced.
- **Why `NoEffect` holds (Linux):** the limit is checked before anything
  changes. Writes and splices into a file go through
  `generic_write_checks` and `generic_write_check_limits`
  (`fs/read_write.c`), file-range copies through
  `generic_copy_file_checks`, which calls the same; a splice that fails
  there leaves its bytes in the pipe (pinned). `Fallocate` relies on the
  file system: shmem (`mm/shmem.c`, `shmem_fallocate`) calls
  `inode_newsize_ok` (`fs/attr.c`) before allocating; tested on memfd
  only, other file systems unverified. The macOS and FreeBSD limit tests
  cover writes with kqueue and with the pool alone; the FreeBSD tests also
  cover `CopyFileRange`, which on 15.1 completes short at the limit on UFS
  and is refused whole on ZFS.
  Windows' `ERROR_FILE_TOO_LARGE` as `NoEffect`: unverified.
- **Pinned** by `tests/process/portable/limits.rs` on each Linux primary: a forked child
  per transfer without the call (killed or refused as above) and with it
  (refused, file length and pipe unchanged); in the main process, after
  the call, `Fallocate`, `Write`, `CopyFileRange` and `Splice` (io_uring)
  at and across the limit; and a program started with `exec` before the
  call (`SIGXFSZ` at its default) and after it (in its `SigIgn` mask).

**Q10 (FreeBSD).** `Fallocate(Reserve)` uses `posix_fallocate` on the
blocking pool. UFS can back blocks in an existing sparse file before
`RLIMIT_FSIZE` fails the request, even though the file length stays fixed.
By default the pool rejects the operation intact with `Unsupported`.
With `Quirks::RESERVE_MAY_ALLOCATE_AT_SIZE_LIMIT`, `EFBIG` completes as
`LimitReached` with `Uncertain` (P10). Signal disposition is independent.
The default `SIGXFSZ` action can still end the process.

On FreeBSD 15.1, the tested UFS volume backed the requested range and
preserved the existing bytes. The tested ZFS dataset failed with
`EOPNOTSUPP`, reported as `Unsupported` with its raw code. Older kernels
can report `EINVAL` for filesystem refusal, which stays `InvalidInput`.
The engine test covers both filesystems. On UFS, `tests/process/portable/limits.rs` pins
default signal termination, failure after allocating blocks in an
existing sparse file, and failure without growth or block allocation
when extending an empty file. Both tests exercise kqueue plus pool and
pool-only. [FreeBSD `posix_fallocate(2)`](https://man.freebsd.org/cgi/man.cgi?query=posix_fallocate)
and [the default vnode allocation path](https://cgit.freebsd.org/src/tree/sys/kern/vfs_default.c?h=releng/15.1#n815).

### io_uring ring size

`IORING_MAX_ENTRIES` is 32768 submission entries and the completion queue
is at most 65536. The engine asks for a completion queue four times the
submission queue, so that three entries per operation (result, zero-copy
notification, cancel) leave room for `Config::ring_entries` operations.
Above 16384 entries the cap of 65536 applies and the in-flight limit,
`(cq − 2) / 3`, falls below `ring_entries`; `Engine::capacity` reports the
real limit. More than 32768 entries is rejected with `InvalidInput` by
`Engine::scope` by default. `Quirks::CLAMP_RING_ENTRIES` substitutes 32768
before ring setup; the actual SQ and CQ limits govern admission and
`Engine::capacity`. Tests `oversized_rings_are_rejected_not_shrunk` and
`oversized_rings_can_be_clamped_explicitly` pin both settings. The Kani
proof `capacity_leaves_room_for_every_entry` covers every queue size.

### File-range copies across file systems

`copy_file_range(2)` copies between two file systems only when both are of
one type that implements it (Linux 5.19 and later, and stable kernels the
change was backported to); otherwise it fails with `EXDEV`, which charon
reports as `ErrorKind::CrossesDevices` by default.
`Quirks::COPY_ACROSS_FILESYSTEMS` permits one bounded positional read and
write (up to 16 KiB) after `EXDEV`, returning the actual short count.
Both offsets must be explicit, both descriptors regular files, neither
in direct mode, and the output cannot use append. Refuse current-position
fallback since a short write cannot safely roll back another alias's file
position. The kernel copy is tried first.
Between Linux 5.3 and 5.18 the kernel copied across file systems itself,
and on some virtual file systems reported success without copying; charon
cannot detect that and does not try. Pinned by
`copy_file_range_reports_crossing_file_systems` (a memfd to `/dev/shm`;
control: without the `EXDEV` mapping the kind is `Other`).

FreeBSD's kernel copies across file systems itself
(`vn_generic_copy_file_range`): on 15.1, copies between UFS and ZFS
succeeded in both directions with the right bytes. The copy stays one
kernel call, so charon does not copy through user space there either.
[FreeBSD `copy_file_range(2)`](https://man.freebsd.org/cgi/man.cgi?query=copy_file_range&sektion=2).

### Memory advice on part of a page, or on pinned pages

`madvise(2)` acts on whole pages and rounds a range out to them, so advice
for a buffer that does not start on a page boundary and span whole pages
would reach the memory beside it; `MADV_DONTNEED` would empty it. On
hugetlb pages it rounds the other way, down to whole huge pages, so advice
for part of one would quietly do nothing. The page is the one mapping the
buffer (`KernelSource::page_size`; 2 MiB for a `PageSize::Huge` slab).
`MemAdvise` rejects such a buffer with `InvalidInput` instead of advising
less or more than it. `Quirks::MEM_ADVISE_ROUNDS_OUT` rounds the range out
to the pages the buffer touches for advice that keeps the bytes, so the
advice reaches its neighbours (T1); for `DontNeed`, which would empty them,
`op::AdviseVouch` is the caller's word that nothing beside the buffer in
those pages is still needed (T2). On huge pages the range then covers
whole huge pages, which takes the place of advising part of one: the
kernel would turn that into no advice. The rounded range must still fit
in `u32::MAX` bytes. And after `MADV_DONTNEED` on a slab pinned in
io_uring's buffer table, the process maps fresh pages while the table keeps
the old ones, so fixed reads and writes would use bytes the buffer no
longer shows; `DontNeed` on pinned memory is rejected with `InvalidInput`
too (other advice keeps the pages and is allowed), and registering a slab
while a `DontNeed` on it is in flight reports `Busy` until it completes.
With `op::AdviseVouch` both go ahead: the caller vouches that no fixed
transfer relies on the pinned pages afterwards.
Pinned by
`mem_advise_rejects_buffers_that_are_not_whole_pages` (control: without the
check the half-page buffer is accepted),
`mem_advise_rejects_parts_of_huge_pages` (a source claiming huge pages; no
real hugetlb slab without a reserved pool; control: with the base page
size the one-page granule is accepted),
`mem_advise_refuses_dont_need_on_pinned_slabs` (control: without the check
it is accepted) and `dont_need_splits_a_pinned_page_from_its_mapping`, the
kernel's side (control: with `Cold` in place of `DontNeed` the page keeps
its bytes and the test fails), and
`register_slab_refuses_while_dont_need_is_in_flight` (control: without the
check the slab is pinned, and a fixed write was seen to send the old
bytes). The opt-ins are pinned by
`rounded_advice_keeps_both_halves_of_the_page` (control: without the flag
the half-page buffer is rejected, as above),
`vouched_dont_need_empties_the_whole_page` (the neighbour reads as zero;
control: without the word it is rejected and keeps its bytes) and
`vouched_dont_need_runs_on_pinned_slabs` (control: without the word,
`mem_advise_refuses_dont_need_on_pinned_slabs` and
`register_slab_refuses_while_dont_need_is_in_flight`).

Windows routes `WillNeed` to
[`PrefetchVirtualMemory`](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-prefetchvirtualmemory).
It is a hint that can fail in whole or in part, and access never depends
on it. `DontNeed` and the populating advice take T1 opt-ins; other advice
is refused with `Unsupported`:

| Advice | Windows candidate | Why it is not routed | Status |
|---|---|---|---|
| `DontNeed` | [`DiscardVirtualMemory`](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-discardvirtualmemory), [`OfferVirtualMemory`](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-offervirtualmemory) | Discarded contents are undefined, not zero; `VmDecommit` gives zeroed pages | Refused; `DiscardVirtualMemory` behind `Quirks::WINDOWS_DISCARD_MAY_KEEP_BYTES` (each page read back as its old bytes or zero in `windows_discard_and_populate_take_their_opt_ins`) |
| `PageOut` | [`VirtualUnlock`](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualunlock) on unlocked pages | Releases them from the working set with their contents, but reports failure (`ERROR_NOT_LOCKED`) | Planned |
| `Cold` | — | No call | Absent |
| `PopulateRead`, `PopulateWrite` | `PrefetchVirtualMemory` | A hint, not a mapping that reports a shortage | Refused; behind `Quirks::WINDOWS_POPULATE_MAY_FAULT_LATER` |
| `HugePage`, `NoHugePage` | `MEM_LARGE_PAGES` | [Large pages](https://learn.microsoft.com/en-us/windows/win32/memory/large-page-support) are reserved and committed in one call, never applied to an existing range | Absent |

### Files mapped into a reservation

Linux maps regular files and block devices through the pool. A
`KernelOnly` reservation exposes the mapping to kernel transfers.
On Linux, a read-only mapping of a memfd sealed against writing and
shrinking can also expose populated pages to the CPU. Other CPU-visible
mappings require the caller's unsafe `Vouch` and a file large enough for
the whole range. Truncation can cause `SIGBUS` on CPU access or `EFAULT`
on a kernel transfer.

Linux stages the file mapping at a temporary address before moving it.
If the move or unmap fails, Charon checks ownership or attempts to
reserve the address with `MAP_FIXED_NOREPLACE`. On kqueue systems and
illumos, Q7 enables fixed replacement of regular files in `KernelOnly` reservations.
See [Q7](#q7-file-map-or-unmap-may-lose-granules) for the failure contract.

A CPU view needs every page mapped while the map can still fail. On
kqueue systems and illumos a vouched view (`ReadWrite` reservation, `vm::Vouch`, T2,
with Q7) wires every page with
[`mlock(2)`](https://man.freebsd.org/cgi/man.cgi?query=mlock&sektion=2)
after mapping and keeps it wired until unmap, which unwires it first.
`mlock` reports a shortage at the call, so the route reserves the
granules again and returns `LimitReached` (`ENOMEM`, `EAGAIN`). Wiring
counts against `RLIMIT_MEMLOCK` and `vm.max_user_wired`, and can be
disabled for unprivileged users (`EPERM`). Pinned by
`wired_view_at_limit` (`tests/process/unix/limits.rs`). illumos asks for the
`proc_lock_memory` privilege (`EPERM` without it), which ordinary users
lack; both cases are pinned by `a_vouched_view_is_wired_or_refused_whole`. A `ReadOnly`
reservation needs a sealed `memfd` and stays `Unsupported`. FreeBSD's `MAP_PREFAULT_READ` maps
only pages already resident, for read access; other pages and first writes
still fault later
([`mmap(2)`](https://man.freebsd.org/cgi/man.cgi?query=mmap&sektion=2)).
A shortage would then surface at a later load or store instead of at the map.

On Windows 10 1803 and later a reservation is one placeholder
(`VirtualAlloc2` with `MEM_RESERVE_PLACEHOLDER`; the calls are resolved
from `kernelbase.dll`, so older systems keep plain `MEM_RESERVE`
reservations, which map nothing).
[`MapViewOfFile3`](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-mapviewoffile3)
with `MEM_REPLACE_PLACEHOLDER` replaces only a placeholder whose address
and size match the view exactly, so a map first splits the placeholders
at its range's edges and coalesces those inside it. A placeholder
refuses `MEM_COMMIT` (`ERROR_INVALID_ADDRESS`), so a commit replaces one
with `VirtualAlloc2`, and a decommit releases each allocation back to a
placeholder with `MEM_PRESERVE_PLACEHOLDER`, one call per allocation.
[`UnmapViewOfFile2`](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-unmapviewoffile2)
with `MEM_PRESERVE_PLACEHOLDER` restores a view's placeholder but takes
only a whole view from its base, so an unmap whose range cuts a view is
`InvalidInput` with no effect. Every failed split, coalesce or
replacement leaves placeholders, so no route here needs Q7. Views fault
pages in from the file on first touch; nothing is populated or wired.
`MEM_RELEASE` frees one allocation, view or placeholder, so dropping a
reservation releases each. Observed on Windows 11 arm64 build 26200:
splits at 4 KiB, a 4 KiB file offset accepted, an exact-size split
refused (`ERROR_INVALID_ADDRESS`), and a view past the end of the file
refused (`ERROR_ACCESS_DENIED`). Pinned by
`windows_placeholder_reservations_split_commit_and_map`.

A reservation made with `Reservation<KernelOnly>::with_read_only_files` maps
files with read access only, on every system above and under the same rules.
So a file opened read-only maps, where the writable mode fails with
`PermissionDenied`: at submission on kqueue systems and illumos, which check
the descriptor first, and on the worker on Linux and Windows. A transfer into
such a granule, and a `VmCommit` of one, fails with `InvalidInput` before
anything starts. Pages are neither populated nor wired. `MemAdvise(WillNeed)`
on a slice asks for them early; one call advises one buffer of at most
`u32::MAX` bytes, so a larger file takes a call per granule.

`Reservation::lend` hands contiguous granules to a device as one address and
length, which `VK_EXT_external_memory_host` can import. Until the
`DeviceLease` drops, taking, lending, unmapping or decommitting any of them is
refused. Pinned by `tests/kernel/portable/read_only_views.rs`. On an Apple M5
with 16 KiB pages, a GPU copy out of a lent 4 MiB view of a file opened
read-only matched the file on MoltenVK 1.4.2 and on Mesa 26.3.3 KosmicKrisp.
Other drivers are not verified.

### Sparse CPU memory (Linux)

`vm::sparse::CpuMemory` requires named reservations and population support.
Its private memfd is sealed against growth and shrinkage. A bind populates
shared pages before exposing them. Unbind replaces the mapping with a
reservation, then punches the file blocks. A failed bind with a known
reservation attempts to release any blocks allocated during population.
Failed cleanup, partial transfers and uncertain flush or invalidate
poison the span. Mapping ownership is tracked separately: teardown
releases known mappings and retains any whose ownership is uncertain.

The host mapping and positional I/O path are CPU-coherent; `msync(MS_SYNC)`
and `madvise(MADV_DONTNEED)` delimit the explicit visibility transitions.
This contract covers Linux shared file pages. Device-specific DMA and
cache maintenance require hardware verification (#161). Constructor file
size limits follow the existing [file-size rules](#file-size).

### Packet rings (Linux)

- **A transmit socket is always writable.** `poll` reports `POLLOUT` while the send
  buffer has room, even if every frame of the ring is taken. So
  `PacketTransmitRing` offers no readiness.
- **A frame the interface refuses blocks the ring.** One above the MTU makes `send`
  fail with `EMSGSIZE`, and the kernel does not move past it. `PACKET_LOSS` would
  skip it without a report, so charon does not set it: drop the ring instead.
- **An outage loses nothing that was not sent.** `send` returns `ENETDOWN` and the
  frames stay in the ring. The receive ring reports `ENETDOWN` once.
- **A sent frame can come back early.** On a virtual interface the kernel can free a
  frame before its receiver has read it. Writing the next frame there can then
  change what the receiver sees, but never memory outside the ring. This follows
  from the kernel's source and has no test.
- **A frame that does not fit is cut.** `RingPacket::wire_len` tells. charon leaves
  `PACKET_COPY_THRESH` off, so no frame takes a second path through the socket's
  queue.
- **Headers in a block are aligned to 8 bytes** (`V3_ALIGNMENT`), not to
  `TPACKET_ALIGNMENT`, which is 16.

Tests: `frames_cross_in_order_while_the_rings_wrap`,
`a_full_receive_ring_counts_what_it_drops`, `limits_and_outages_are_reported` and
`an_overlong_frame_is_an_error`, on Linux 6.8 over a veth pair.

### AF_XDP sockets (Linux)

- **The transmit index can lag.** Linux 6.8 copies 32 frames per call, returns
  `EAGAIN` for the rest and moves the shared consumer index only later. A full queue
  returns the same error. `XdpSocket::send` calls once per 32 frames that may be
  left, so it stops either way.
- **Names need another socket.** An `AF_XDP` socket refuses `SIOCGIFINDEX` with
  `EOPNOTSUPP`, the error for a missing zero-copy mode. charon looks the name up on a
  Unix socket.
- **An outage loses nothing that was not sent.** `send` returns `ENETDOWN` and the
  frames stay in the ring.
- **Shared memory takes its mode from the first socket.** Linux refuses bind flags on the
  others and gives them the first one's. A second socket on the same queue would share
  the first one's rings, which charon does not support: it fails with `EINVAL`.
- **Layouts before Linux 5.4** lack the flags words and are refused with
  `Unsupported`.

Tests: `frames_cross_in_order_while_the_rings_wrap`,
`an_exhausted_receiver_counts_what_it_drops`, `refusals_and_outages_are_reported`,
`forwarded_frames_cross_in_order_both_ways`, `forwarded_parts_stay_one_frame`,
`a_refused_forward_returns_the_frame` and `a_failed_shared_open_leaves_no_socket` in
`net::xdp`, on Linux 6.8 over a veth pair in
copy mode. Zero-copy has run on no interface yet; only its refusal is tested.

### RDMA connections (Linux)

- **Seven tries can mean forever.** The specification gives that meaning to a count of
  seven for a receiver that is not ready. Linux's software device `rdma_rxe` also gives
  it to a peer that does not answer, so a lost peer would never show. charon uses six
  for both.
- **Closing waits for events.** `ibv_destroy_cq` blocks until every event is
  acknowledged. `RdmaConnection` acknowledges each one as it takes it.
- **A refused access has two names.** `rdma_rxe` answers with "remote invalid request" if
  the whole connection lacks the right, and with "remote access error" for a wrong key or
  range. charon reports both as `PermissionDenied`.
- **The library's inline functions are not exported.** Sending, receiving and polling
  go through the function table in `struct ibv_context`, whose offsets charon asserts.

Tests: `messages_cross_in_order_both_ways`, `arming_reports_the_next_message`,
`the_shorter_limit_holds`, `a_lost_peer_ends_the_connection` and
`bad_configurations_and_addresses_are_refused` in `net::rdma`, on Linux 6.8 arm64 and
7.3 x86-64, and `a_window_takes_writes_and_gives_reads` and
`a_window_refuses_what_its_owner_did_not_allow` on Linux 7.3 x86-64, all over
`rdma_rxe`. No RDMA hardware has run them.

### RDMA datagrams (Linux)

- **The sender's address has two forms.** The device writes 40 bytes before each
  datagram: an InfiniBand or IPv6 header, or 20 bytes without meaning and an IPv4 header.
  Nothing says which. charon decides as Linux does (`ib_get_rdma_header_version`):
  by the version in the first byte and, if that is 6, by the checksum of an IPv4 header.
- **Half of all keys are privileged.** Linux refuses a key with the highest bit to a
  process without `CAP_NET_RAW`. charon refuses it to all.
- **An address handle must outlive its sends.** `remove_peer` counts what the device still
  has and is `Busy` until then.

Tests: `datagrams_name_a_sender_that_can_be_answered`, `arming_reports_the_next_datagram`,
`a_lost_datagram_ends_nothing` and `bad_sizes_and_peers_are_refused` in
`net::rdma::datagram`, on Linux 7.3 x86-64 between two sockets of one `rdma_rxe` device with
an IPv4 address. IPv6 and InfiniBand headers have unit tests only.

### Link timeouts on worker-only operations

The kernel arms an `IORING_OP_LINK_TIMEOUT` only once the operation it
bounds returns from its first attempt (`__io_issue_sqe`). Opcodes whose
`prep` sets `REQ_F_FORCE_ASYNC` make that attempt in an io-wq worker and
block in it, so the deadline is armed after the operation ended and never
fires: a splice or tee from an empty pipe waits for ever. A `LinkTimeout`
directly after `Shutdown`, `Statx`, `MkdirAt`, `UnlinkAt`, `RenameAt`,
`FsSync`, `Fallocate`, `Splice`, `Tee`, `MemAdvise`, or an `OpenAt` that
may create or empty a file, is rejected with `Unsupported` instead of being
accepted as a deadline that does not hold; the chain comes back intact. No
opt-in lifts it: an unbounded deadline is no route at any tier. Cancelling
the bounded operation by its ticket still works. Pinned by
`a_link_timeout_cannot_bound_a_worker` (the kernel's side, below the
engine: no completion 200 ms past a 20 ms deadline, then the splice's
cancel ends both) and `a_link_timeout_after_worker_only_work_is_refused`
(control: without the check the fsync chain is accepted). Only splice and
tee are seen blocking here; the rest of the list is read from the kernel
source (`io_uring/fs.c`, `sync.c`, `statx.c`, `advise.c`, `net.c`,
`openclose.c`), not pinned.

### Signal waits and other threads' signal masks

Block signals on the main thread before starting other threads. Unix
threads inherit the mask. A process-directed signal may reach any unblocked
thread and take its default action. Charon can inspect only the submitting
thread and rejects an unblocked signal there with `InvalidInput`. The API
excludes unmaskable and synchronous fault signals. Standard signals coalesce.
Real-time signals queue in order with their values. Offsets beyond the native
real-time range are invalid. DragonFly and Apple targets reject real-time waits.

Kqueue shares one `EVFILT_SIGNAL` registration across waits for each signal.
It also checks pending signals at submission. FreeBSD consumes a pending
signal with zero-timeout `sigtimedwait`. Its real-time range is 65–126.
A wait takes only signals pending for the engine thread or the process:
one sent to another thread stays pending there, and the wait goes on
(except on Apple systems, Q2).
Real-time signals are taken lowest number first, and each number's queue in
the order sent, with the sender's code, process ID and whole `sigval`.
Canceling a wait whose signal is already pending ends it as canceled with
`NoEffect` and leaves the signal pending for the next wait.
Apple's consumption rule is Q2. Kqueue rejects ignored signals at submit,
including default-ignored `Child`, `WindowChange`, `Urgent` and `Io`.
Changing a disposition to `SIG_IGN` later may strand a wait until cancellation.

Windows maps `CTRL_C_EVENT` to `Interrupt`, break to `Quit`, close to
`Hangup`, and log-off or shutdown to `Terminate`. The first
`ProcessControlBlock::block_signals` installs the process-wide handler
and binds its static block. A second block, unsupported signal or wait
for an unblocked signal receives `InvalidInput`. The handler publishes a
pending bit before posting to armed ports. An engine registers its port
before consuming pending bits and removes it before close. Repeated
signals coalesce. Sender information is absent. Console attachment,
service status and handlers registered later can prevent delivery.

`tests/process/unix/sigterm.rs` exercises process-directed delivery on Linux, macOS
and FreeBSD. Linux checks standard coalescing, real-time values, and
submitting-thread masks. On FreeBSD 15.1, `tests/kernel/freebsd/engine/signals.rs` checks
thread-directed delivery to the engine thread and to another thread,
real-time values and order, and cancellation with a pending signal.
Kani proves signal-number round trips.
The console loom models check wakeups and port lifetime. Windows tests
deliver a real Ctrl-Break to a child process; a real Ctrl-C, close, log-off or shutdown is not
tested.

### Signal waits in chains

Every signal sent to the process, wanted or not, wakes each signalfd's
wait queue, and io_uring then reads the signalfd again; after 128 such
attempts (`APOLL_MAX_RETRY`) it completes the read with `EAGAIN`. Charon
absorbs this: the io_uring driver submits the wait again, under the same
ticket, unless it was cancelled meanwhile, in which case it ends as
cancelled. A kernel link cannot follow a resubmitted request.
`submit_chain` refuses `SignalWait` with `Unsupported`.
`submit_portable_chain` can order successors in userspace after the final
completion. To bound a wait, run a separate `Timeout` and cancel the one
that loses. Pinned by `a_wait_outlasts_unwanted_signals` (300
real-time signals before the wanted one; control: without the retry it
fails with `WouldBlock`), `a_wait_given_up_on_and_then_cancelled_ends`
(control: without the cancel mark the wait is submitted again and the
engine never finishes) and `a_wait_cannot_be_linked` (control: without the
check the chain without a link timeout is accepted).

### Readiness and fences

`PollReady` waits as `poll(2)` does and moves no data, so it needs no
non-blocking descriptor and takes no opt-in. It refuses regular files,
directories and block devices at submission (`InvalidInput`): `poll` calls
them ready whatever their state. The pool can run it on Linux, macOS and the
BSDs behind `Quirks::POOL_MAY_WAIT`, since the wait holds a worker without a
bound.

| Kernel behaviour | What charon does |
|---|---|
| io_uring leaves `EPOLLPRI` out of the events it compares a wakeup with (`IO_ASYNC_POLL_COMMON`, `io_uring/poll.c`, Linux 6.8 and current), so its poll for TCP out-of-band data never ends | A wait for `PRI` polls an epoll instance that watches the target. If another thread uses the readiness up before the result is read, the operation fails with `WouldBlock` |
| illumos wakes a waiter for out-of-band data only if it asked for `POLLRDBAND` | `PRI` asks for both, and either is reported as `PRI` |
| No filter reports priority data on every kqueue system, and Redox has no event for it | `PRI` is `Unsupported` there. The `poll(2)` primary takes it |
| `epoll_ctl` refuses a character device without poll support (`EPERM`), which `poll` and io_uring call readable and writable | It is ready at once. `PRI` alone, which would never end, is `InvalidInput` on io_uring and epoll |
| FreeBSD and NetBSD refuse a write filter on a pipe whose reader is gone | The operation completes with what `poll` reports |
| A missing reader is `POLLERR` on Linux and `POLLHUP` elsewhere | Passed on as `ERR` or `HUP` |
| Windows keeps one readiness registration per socket ([`ProcessSocketNotifications`](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-processsocketnotifications)), shared by duplicated handles, and a second on the same port replaces the first without an error | A second `PollReady` on a socket or its duplicate is `Busy` while one waits. Only sockets opened without overlapped I/O can be registered twice: Windows associates the others with one port, once |
| A Windows registration outlives its port while a duplicate of the socket is open, and every other port is refused (`WSAEINVAL`) until it is removed | A wait in another engine is `InvalidInput`. Teardown removes each registration before it closes the port |
| A Windows registration for reading alone never reports the peer's close | The driver asks for the hang-up too, and reports it as `HUP` and `IN` |
| The packet that removes a Windows registration is the last one with its key | The operation completes on that packet, so a reused slot never sees an older wait's |

On IOCP the socket must be registered with the engine, `PRI` is
`Unsupported`, and so is any other descriptor. Systems before Windows 11 and
Windows Server 2022 lack the call, and `Engine::supports` returns `false`.

Pinned by `poll_ready.rs` on every Unix primary and on Windows, and
`priority_data_wakes_a_blocked_wait` and
`a_device_without_poll_support_is_ready` on Linux.

`FenceWait` waits for a Linux `sync_file`. A failed fence polls readable like
a successful one, so the operation reads the fence's status
(`SYNC_IOC_FILE_INFO`) and fails with `FenceFailed`. A driver may report
work lost to a reset as `ECANCELED`; the code is kept, but the kind is never
`Canceled`, which a graph does not count as a failure. A kernel link would
start what follows a failed fence, so a graph starts it in userspace, and
`submit_chain` takes only a `LinkTimeout` after `FenceWait`
(`Unsupported`). The pool runs it behind `Quirks::POOL_MAY_WAIT`. Pinned by `a_failed_fence_stops_the_write_after_it` (a
`sw_sync` timeline closed before its fence signals) and
`a_failed_fence_is_never_a_cancellation`.

### Child processes

- Windows gives a child one command-line string. `ChildCommand::arg` quotes
  for `CommandLineToArgvW` and the C runtime. `cmd.exe` splits by other
  rules, so a quoted argument could run a second command there: `Spawn`
  refuses `.bat` and `.cmd` programs with `InvalidInput`, trailing dots and
  spaces included. It also refuses a socket as a standard handle.
- The Windows handle list limits what `Spawn`'s child inherits. The three
  duplicates it passes are inheritable while `CreateProcessW` runs, so a
  thread that starts a process without such a list at that moment leaks
  them into its child. [CreateProcessW](https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw)
- `ChildCommand::cgroup` on Linux gives up the shared memory of the plain
  route: a `clone3` child that shares memory needs a stack switch only
  assembly can make. The kernel copies the page tables instead, so the spawn
  takes longer the more memory the process uses.
- A child that starts in a frozen control group stops before it runs its
  program. The `Spawn` completes when the group thaws and holds its worker
  until then, so it needs `Quirks::POOL_MAY_WAIT` (T1, P8). Pinned by
  `a_control_group_needs_the_opt_in` and
  `a_child_starts_in_its_control_group`, which needs a delegated group.
  [cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- When `posix_spawn` fails on macOS, the kernel reaps the child itself just
  after the call returns; until then `waitpid(-1)` reports a running child.
- macOS delivers `NOTE_EXIT`, or refuses the watch with `ESRCH`, before
  `waitpid` can reap the child. The kqueue driver waits for that step;
  without it a `WaitMode::Reap` leaves a zombie.

`tests/integration/portable/spawn.rs` pins these on each primary, and
`a_reaped_child_is_gone` the last one.

### Futex words

`FutexWake` completes with the number of waiters it woke, on every system.

Linux uses `futex(2)`, which counts them, and which io_uring shares. Asked to
wake none, `FUTEX_WAKE` still wakes one waiter, so charon answers 0 without the
call; io_uring's wake returns 0 by itself. Other
systems have no such call, or one that does not count: macOS's
[`os_sync_wake_by_address_any`](https://developer.apple.com/documentation/os/os_sync_wake_by_address_any)
also succeeds for a waiter that is already awake, FreeBSD's
[`_umtx_op(2)`](https://man.freebsd.org/cgi/man.cgi?query=_umtx_op&sektion=2)
and Windows's `WakeByAddressSingle` return no number, and illumos parks on a
thread. A `FutexWord` is private to the process, so there it carries its own
list of waiters: a lock, a condition variable and two counters. A wait takes the
next ticket under the lock, and a wake releases the oldest ones.

`FutexWake` never waits for a peer. It runs inline, or on the pool. Outside
io_uring, `FutexWait` needs `Quirks::POOL_MAY_WAIT`: each wait holds an
engine-local worker until its wake, a cancel withdraws it only while it is
queued, and teardown waits for the wake. A `FutexWake` sent to the pool behind
the last free worker waits with it. `tests/integration/portable/futex.rs` pins
the count, the refusal, the cancel and the teardown.

### Extended attributes

| System | Names | Policies | Buffer too small |
|---|---|---|---|
| Linux, Apple | The system's own | All, in the kernel | `ERANGE` |
| NetBSD | `user.` and `system.` prefixes | All, in the kernel | The call cuts the value short without an error |
| FreeBSD | The `user.` or `system.` prefix selects the `extattr(2)` namespace; any other name is `Unsupported` | `ReplaceOrCreate`; the call cannot tell a new attribute from an old one, so `Create` and `Replace` are `Unsupported` at submit | As NetBSD |
| illumos | A file name; each attribute is a file in a hidden directory of its owner ([`fsattr(7)`](https://illumos.org/man/7/fsattr)) | `ReplaceOrCreate` and `Create`; no call replaces only a name that exists, so `Replace` is `Unsupported` at submit | One `readv(2)` with a byte to spare tells |

On illumos a missing attribute is `ENODATA`, as on Linux, and names that
would leave the attribute directory (`.`, `..`, any `/`) are `InvalidInput`.
Both ways by path open the owner, so they need read permission and are refused
for anything but a file or directory. A new value is written to a second
attribute, which then takes the name with `renameat(2)`, or with `linkat(2)` for
`Create`, so a reader sees the old value or the new one. A process that dies in
between leaves an attribute named `charon-tmp.PID.N`. Pinned by
`attributes_are_read_whole_or_refused` and
`attributes_are_set_whole_by_policy`.

Where the call cuts a value short, a read that filled the buffer is repeated
into one byte more, and a longer value fails with `ERANGE` instead of a
partial success. OpenBSD has no such calls and DragonFly has no route, so both
return `Unsupported` at submit. On NetBSD the file system decides: tmpfs, for
one, completes with `Unsupported`. Pinned by
`attributes_round_trip_and_never_come_back_cut_short`.

### File access advice and range writeback

`FileAdvise` is `posix_fadvise(2)` on Linux and FreeBSD. Apple systems have
no such call. `F_RDADVISE` reads a range ahead, so `FileAdvice::WillNeed`
uses it; a range past the end of the file completes without a call, as
`posix_fadvise` does, where `F_RDADVISE` reports `EFBIG`. `F_RDAHEAD` and
`F_NOCACHE` change the whole file for every descriptor or for one, not a
range, so the other advice is `Unsupported`
([`fcntl(2)`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/fcntl.2)).
Pinned by `will_need_reads_ahead_a_file_range`.

`SyncFileRange` starts or waits for writeback of a range without a durable
flush. Apple systems have no such call either. `msync(2)` on a temporary
mapping would write the range, but `vm_map_msync` discards the result of the
write, so a wait could not report a failure
([XNU `vm_object_sync`](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/vm/memory_object.c));
use `FsSync` there.

NetBSD's `fsync_range(2)` with `FDATASYNC` writes a range and waits for it
without flushing the disk's cache. It cannot do either half alone, so the
flags must hold `WRITE` and `WAIT_AFTER`; others are `Unsupported`. The
descriptor must be open for writing (`EBADF`). FreeBSD, OpenBSD and DragonFly
have no range call. Pinned by `a_range_is_written_back_and_waited_for`.

illumos has no range writeback, and its `posix_fadvise(3C)` accepts every
advice and does nothing, so neither operation has a route there.

### Hole punching on illumos

`Fallocate` has no route on illumos. `F_FREESP` frees a range, but a range
that ends past the end of the file makes the file longer (seen on ZFS, OmniOS
r151060), where `PunchHole` promises to keep the size. Checking the size first
would leave a race: a file truncated between the check and the call grows
back. tmpfs refuses any range that does not reach the end (`EINVAL`), and
neither file system reserves space.

### I²C controls

`I2cControl` names what Linux's `i2c-dev` offers: an adapter's function bits, a
device address the descriptor keeps, and SMBus transactions. FreeBSD and NetBSD
take whole transactions with the address in each message, and report no function
bits. The other systems have no such device interface for applications. So only
Linux has a route.

`PipeDisconnect` names a client of a Windows named pipe. A FIFO's openers are
anonymous and leave only by closing it, and `Shutdown` ends a socket
connection, so no Unix backend has a mechanism for it.

### Vnode watches

`WatchVnode` registers `EVFILT_VNODE` with `EV_ONESHOT`. The kernel
and filesystem choose the event flags. These flags were observed on
FreeBSD 15.1 (UFS and ZFS), macOS 27.2.1 (APFS) and DragonFly 6.4.2
(HAMMER2).

| Change | UFS and ZFS | APFS | HAMMER2 |
| --- | --- | --- | --- |
| Append | `WRITE`, `EXTEND` | `WRITE`, `EXTEND` | `WRITE`, `EXTEND` |
| Overwrite existing bytes | `WRITE` | `WRITE` | `WRITE` |
| Grow with `ftruncate` | `ATTRIB` | `ATTRIB`, `EXTEND` | `WRITE`, `EXTEND` |
| Shrink with `ftruncate` | `ATTRIB` | `ATTRIB` | `WRITE` |
| `chmod` | `ATTRIB` | `ATTRIB` | `ATTRIB` |
| Add hard link | `LINK` | `LINK` | `LINK` |
| Unlink a name that is not the last | `DELETE` | `DELETE`, `LINK` | nothing |
| Unlink the last name | `DELETE` | `DELETE`, `LINK` | `DELETE` |
| Rename | `RENAME` | `RENAME` | `RENAME` |
| Add an entry to a watched directory | `WRITE` | `WRITE` | `WRITE` |

To include truncation, watch for both `ATTRIB` and `WRITE`. On DragonFly,
removing a name other than the last ends no watch; compare link counts with
`Statx` if that matters. Charon returns the requested flags, plus `REVOKE`
if access is revoked. Changes before collection can coalesce into one
completion. Check the target's state after acceptance to account for
changes before registration. Sockets and anonymous pipes are refused with
`EINVAL` (`InvalidInput`), or with `EOPNOTSUPP` (`Unsupported`) on DragonFly.

Each watch registers its own duplicate of the target. Two watches on one
descriptor have distinct keys, and canceling one leaves the other armed.
The native suite covers event delivery, masking, coalescing, cancellation,
slot reuse, teardown and refusal. Forced unmount reported `REVOKE` with
`EV_EOF` on md-backed UFS, a ZFS dataset and a detachable APFS image. The
macOS engine delivered `REVOKE` to a watch that asked only for `ATTRIB`.
Forced unmount is unverified on DragonFly.
[Apple vnode notifications](https://developer.apple.com/library/archive/documentation/Darwin/Conceptual/FSEvents_ProgGuide/KernelQueues/KernelQueues.html) ·
[FreeBSD `kqueue(2)`](https://man.freebsd.org/cgi/man.cgi?query=kqueue&sektion=2).

### File locks

`LockFile` and `UnlockFile` expose each system's own lock, so the meaning of
a lock differs by system.

| System | `WholeFile` | `Bytes` | Owner | Enforcement |
| --- | --- | --- | --- | --- |
| Linux | `flock(2)` | `F_OFD_SETLK` | Open file description | Advisory |
| Apple, FreeBSD, NetBSD, OpenBSD, DragonFly, illumos | `flock(2)` | Refused (`Unsupported`) | Open file description | Advisory |
| Solaris, Redox | Refused (`Unsupported`) | Refused (`Unsupported`) | — | — |
| Windows | `LockFileEx` on bytes `0..u64::MAX` | `LockFileEx` | Handle | Mandatory for other handles' reads and writes |

Windows Server 2025 can report a nonzero IOCP byte count when a pending
`LockFileEx` completes. Charon ignores that field for locks, including on
cancellation. See `locks_conflict_wait_and_cancel_on_the_port`.

Redox relibc currently returns success from `flock` without acquiring a
lock, so the engine refuses both lock and unlock requests. Its vectored
I/O also reads destination memory before transferring, which uninitialized
and kernel-only buffers forbid (P1, P10). The pool therefore moves each
segment of a `Readv` or `Writev` with its own system call, as on Windows: it
ends at the first short segment, other work can act on the file between
two segments, and an error after some bytes moved completes with their count.
It takes regular files only, since a pipe could make a later segment wait
while the first already holds bytes. Scalar transfers bypass relibc's Rust
byte references. A Redox
`SymlinkAt` failure reports uncertain effects because relibc creates the
inode before writing its target. Redox's pipe `F_GETFL` does not identify the access
end. The readiness driver first performs a nonblocking raw transfer so an
invalid end fails with `EBADF` even if it would never provide readiness.
Relibc's IPv4 `connect` replaces the descriptor through `dup2`, so connecting
an engine duplicate would leave the original unconnected. The readiness
primary declines `Connect` for that reason. Redox's `accept` takes no flags, as
on Apple systems: the driver sets close-on-exec right after, and an `exec` on
another thread in between passes the socket on.
Redox's `smolnetd` delivers TCP EOF readiness on `shutdown(Shutdown::Write)`
rather than bare close of the peer handle.

### UDP on Redox

The event primary carries `SendMsg` and `RecvMsg` on nonblocking IPv4 UDP sockets.
Redox's network server (`netstack`, whose UDP scheme is `src/scheme/udp.rs`) and relibc
limit them:

| Behaviour | What the engine does |
|---|---|
| A receive with less room than the datagram panics the server, which ends all networking on the system | Receives into a buffer of 65,507 bytes that the driver keeps, then copies what fits and reports `payload_truncated` |
| A datagram above 1458 bytes is accepted and lost, and one larger than the server's buffer panics it | Refuses it at submission with `EMSGSIZE` |
| `sendmsg` fails with `EOPNOTSUPP`, and `sendto` refuses flags together with an address | Calls `sendto` without flags, so the socket must be nonblocking |
| There is no IPv6, packet information, segmentation or transmit time | Refuses them at submission. A receive reports complete control data without a record |
| relibc forms Rust references to the payload | Copies it, so a buffer that the CPU cannot reach is `Unsupported` |

`Recv`, `Read` and their streams are refused on a UDP socket, since they would pass the
caller's length on. The server does not implement `fstat`, so registration takes a
descriptor that answers `SO_TYPE` as a socket. A TCP socket cannot be registered, since
`SO_ACCEPTCONN` fails with `ENOPROTOOPT` and does not tell a listener from a stream. Results come from a guest of image build
628. Tests: `net_op_udp_graph_preserves_short_and_empty_datagrams`,
`redox_udp_refuses_what_the_scheme_loses_and_waits_for_the_rest`.

### Calls Redox does not carry out

The engine refuses these with `Unsupported`; no opt-in enables them. The
results come from a guest of image build 615 (kernel `85743b65`) with the
paired relibc.

| Operation | What Redox offers |
|---|---|
| `ReadDirect`, `WriteDirect`, `ReadvDirect`, `WritevDirect` | No flag bypasses the cache |
| `FileAdvise`, `SyncFileRange`, `GetXattr`, `SetXattr`, `FGetXattr`, `FSetXattr`, `CopyFileRange` | relibc exports no such function |
| `Fallocate` | `posix_fallocate` only sets the length: 64 MiB changed neither the block count nor the free space, and 1 TiB succeeded on a disk of less than 1 GiB |
| `MemAdvise` | `madvise` returns 0 and does nothing; memory kept its bytes after `MADV_DONTNEED` |
| `SetOption` | `setsockopt` returns 0 without effect: afterwards TCP and UDP buffer sizes are unchanged, and `TCP_NODELAY`, `SO_KEEPALIVE`, `SO_LINGER`, `IP_TTL` and `IP_TOS` cannot be read back |
| `Connect` on the event scheme | An IP `connect` replaces the descriptor, and a Unix-domain one does not tell a pending connection from a refused one (below) |
| `MemMap`, `MemUnmap` | A mapped view cannot be wired (below) |
| `Spawn` | `posix_spawn` ignores `POSIX_SPAWN_SETSIGDEF`, so a child would inherit ignored signals |
| `PipeDisconnect` | A Windows named-pipe call |

`mlock` also returns 0 for any range, a range of 1 TiB included. A mapped
file view cannot be wired, so `MemMap` and `MemUnmap` have no route. The
kernel still reads a page after `mprotect(PROT_NONE)`: `write` from one
succeeds where other systems report `EFAULT`. The reservation API hands out
no such range.

A nonblocking Unix-domain `connect` returns `EAGAIN` until the listener
accepts, the socket polls writable at once, and a path whose listener is gone
returns `EAGAIN` too. A driver cannot tell a pending connection from a
refused one, so `Connect` is declined for Unix-domain peers as well.

On Linux, `flock` locks and open file description locks do not see each
other, so a whole-file lock and a byte-range lock on one file never
conflict. POSIX `F_SETLK` locks, which a process loses when it closes any
descriptor for the file, are not used. Windows `UnlockFileEx` must name the
exact range of an earlier lock. Unix byte ranges must fit `off_t`; a range
past it is refused (`InvalidInput`) before any call.

A Unix lock that waits would block a thread, so `LockWait::Wait` is refused
there (`Unsupported`) unless `Quirks::POOL_MAY_WAIT` lets the pool wait for a
registered file ([opt-ins](#opt-ins)). Windows waits on the completion port;
cancelling a pending wait takes no lock. With `LOCKFILE_FAIL_IMMEDIATELY`,
a conflict fails with `ERROR_LOCK_VIOLATION` (`WouldBlock`) and queues no
packet. `Inline` makes that call for a registered overlapped handle to a
file on a local disk or to a character device, on every primary. It declines
a synchronous handle, whose calls the kernel queues behind each other, and a
remote file, whose server the call waits for. Should a try pend all the same,
`Inline` cancels it and reports a conflict, or the lock if it was granted
first; no test has seen one pend. Native tests cover conflicts, shared
holders, cancellation, a granted wait and refusals on macOS arm64 (APFS), Linux 6.8 arm64 (ext4,
io_uring, epoll and pool-only) and Windows 11 arm64 (NTFS).
[Linux `fcntl(2)`](https://man7.org/linux/man-pages/man2/fcntl.2.html) ·
[`LockFileEx`](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-lockfileex).

### Symbolic links on Windows

`SymlinkAt` makes a new entry and turns it into a link with
`FSCTL_SET_REPARSE_POINT`. Nobody else can open the entry before it is a link:
an open in between fails with a sharing violation. If the second step fails the
entry is removed, and the failure reports uncertain effects only if the removal
fails too.

- A link is made for a file or for a directory, and does not work for the other.
  The pool looks at the target first: a directory, or a link to one, gives a
  directory link. Anything else, and a target that does not exist yet, gives a
  file link. The look follows no link on the way to the target and fails the
  operation if it meets one.
- The target is relative and made of plain names, `.` and `..`, with `/` stored
  as `\`. A target from a root or a drive is `Unsupported` at submit.
- Windows asks for `SeCreateSymbolicLinkPrivilege`, which administrators hold
  disabled. The worker enables it for its own thread while it makes the entry
  and the link: enabling it only for the control call is refused. Without it the
  operation fails with `PermissionDenied`.

Pinned by `symbolic_links_are_created_relative_to_directory_handles`.

### File data hints and extended attributes on Windows

Windows has no call with the shape of these Unix ones. The pool takes the
part each native call keeps exactly and refuses the rest intact.

| Operation | Native call | What differs |
| --- | --- | --- |
| `SyncFileRange` | `NtFlushBuffersFileEx` with `FLUSH_FLAGS_FILE_DATA_ONLY` | No range: every step writes the whole file's dirty data back and waits, without metadata or a device flush. A write error outside the range is reported too. The handle needs write or append access. NTFS, FAT and exFAT only |
| `FileAdvise` | Cached reads into a scratch buffer | `WillNeed` only, up to the first 64 MiB of the range, so that one hint does not hold a worker for a whole large file. A synchronous handle (its file pointer would move) and an unbuffered one (nothing would be cached) are declined. A range another handle locked ends the hint |
| `GetXattr`, `FGetXattr` | `NtQueryEaFile` | A missing attribute is `NotFound`. The value passes through a buffer of this process, so memory only the kernel reaches is refused |
| `SetXattr`, `FSetXattr` | `NtSetEaFile` | Always replaces or creates: `Create` and `Replace` have no atomic form and are `Unsupported`. An empty value would delete the attribute and is `Unsupported` |

`FsSync` runs on the pool too: `NtFlushBuffersFileEx` returns only once the
flush is done and takes no event or completion context, so the completion
port has no route for it.

A mapping with `PrefetchVirtualMemory` would read ahead without a copy, but
while it exists other users cannot truncate the file
(`ERROR_USER_MAPPED_FILE`). Attribute names are 1 to 254 printable ASCII
characters without `\ / : * ? " < > | , + = [ ] ;`, and NTFS ignores their
case. `GetXattr` and `SetXattr` take a plain path without a directory
handle, as on Unix. Here it starts with a drive letter: any other form names a server, a
device or the process's current directory. The pool opens the rest relative
to the drive's root without following a reparse point, and refuses a remote
drive. `write_back_covers_every_step`, `read_ahead_takes_will_need_only` and
`extended_attributes_round_trip` cover IOCP and pool-only engines on
Windows 11 arm64 and Windows Server 2025 x64 (NTFS).
[`NtFlushBuffersFileEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntflushbuffersfileex) ·
[MS-FSCC extended attributes](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/0eb94f48-6aac-41df-a878-79f4dcfd8989).

### Very long timers

A `Timeout` on kqueue waits at most 2^30 seconds (34 years). `Duration::MAX` asks for a wait
without end, but the kernel's timer overflows and ends it at once: rustix casts more than
2^63 nanoseconds to a negative number, and FreeBSD 15.2 adds the time since boot, whose sum
must stay below 2^31 seconds. `a_timeout_beyond_the_kernels_range_does_not_end_early` covers
every primary.

### Serial devices

`SerialControl` acts on terminal devices: UARTs, USB serial adapters and
pseudoterminals. Open a device with `O_NOCTTY | O_NONBLOCK`, so the open
neither takes the controlling terminal nor waits for carrier. Drivers
differ in what they accept and apply. A Linux pseudoterminal ignores the
character size and parity, and a FreeBSD one keeps 115200 for faster
rates, while `tcsetattr` reports success; `Configure` catches both by
reading the settings back and restores the previous ones.

| Behaviour | Linux 6.8 | macOS 27.3 | FreeBSD 15.2 | NetBSD 11.1 | OpenBSD 8.0 | DragonFly 6.4 | illumos |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Pseudoterminal applies `CS5` and parity | no | yes | yes | yes | yes | yes | yes |
| Pseudoterminal applies rates above 115200 | yes | yes | no | yes | yes | yes | yes |
| `TIOCEXCL` refuses later opens (`EBUSY`) | yes | accepted, not enforced | yes | yes | yes | yes | refused (`EINVAL`) |
| Device read after the controller closes | 0 (end of file) | 0 | 0; kqueue refuses to register it (`ENXIO`), so `Read` is refused at submission | 0; kqueue refuses to register it (`ENOENT`) or reports nothing, so `Read` is refused or waits until cancelled | 0; a fresh kqueue registration reports end of file, but a `Read` on a device with earlier transfers can wait until cancelled | 0 | 0 |
| Device write after the controller closes | `EIO` | `EIO` | `ENXIO` | `EIO` | `EIO` | `EIO` | `EIO` |
| Controller read after the device closes | `EIO` | 0 | 0 | 0 | 0 | 0 | `EAGAIN`, no hangup |
| Device write buffer before `EAGAIN` | 11776 bytes | 1024 | 1984 | 1024 | 8192 | 2100 | 16384 |

A write larger than the line's buffer completes short. kqueue caps a
write to a blocking descriptor at the space `EVFILT_WRITE` reports. macOS
reports none for a pseudoterminal controller and DragonFly none for a
device, though each accepts bytes, so such writes move a byte at a time;
open the descriptor non-blocking to avoid it. The
superuser can still open an exclusive device. Settings stay after the
last close as the driver keeps them; charon does not restore them.

`Configure` and `Discard` never wait. `SerialDrain` (`tcdrain`) waits until the
line has taken every byte written, which flow control can put off for ever, so
it needs `Quirks::POOL_MAY_WAIT` and engine-local workers. On a pseudoterminal
it waits for the controller to read on macOS and the BSDs, and ends at once on
Linux, whose pseudoterminals pass bytes on without an output queue
(`a_drain_waits_for_the_output`).

`SerialWait` waits for a change of the modem lines on Linux (`TIOCMIWAIT`) under the
same conditions as a drain. The kernel compares the lines with their state when the wait
starts, so a change before that does not count, and nothing but a change ends the wait.
Which line changed comes from the driver's counters (`TIOCGICOUNT`).
`modem_line_waits_report_the_line_that_changed` covers a PL011 on Linux 6.18 whose lines
loop back inside (`TIOCM_LOOP`). The BSDs, macOS, illumos and Solaris have no such wait.

Break, parity and framing errors arrive in-band on Unix (`PARMRK`), and no
pseudoterminal produces them, so they are not tested. The error a pending transfer and
later controls see when a USB serial adapter is unplugged is planned with such an adapter.
Native tests cover configuration, rollback,
discarding, exclusive access, transfers, short writes, hangup, stale ids
and refusals on pseudoterminals.
[POSIX `tcsetattr`](https://pubs.opengroup.org/onlinepubs/9799919799/functions/tcsetattr.html) ·
[Linux `tty_ioctl(4)`](https://man7.org/linux/man-pages/man4/tty_ioctl.4.html).

On Windows, `Inline` controls a communication port through a registered
overlapped handle; a synchronous one is declined, since a pending read on it
would hold the control up. `SetCommState` sends several device requests, so
`Configure` puts the previous settings and timeouts back after any failure.
It also sets the timeouts so that a read ends with the first bytes to
arrive, as on Unix. A port left with its default timeouts completes a read
only once the whole buffer is full. `COMMTIMEOUTS` has no endless wait of
this kind: a read that gets nothing for 49 days completes with 0 bytes. A
port opens for one handle at a time, so exclusive access always holds and
shared access is refused. `serial_ports_are_configured_and_transfer` covers
the inbox driver on an emulated 16550 in Windows Server 2025 x64; USB
adapters are not tested. `SerialDrain` (`FlushFileBuffers`) has the conditions it
has on Unix. It waits for the driver to finish the writes before it, also while the
peer holds the line up (`a_drain_waits_for_the_line`). The inbox driver finishes a write
once the port's hardware has the last bytes, so these can still be on their way.

`SerialWait` (`WaitCommEvent`) completes on the port with the events that happened. The
port remembers events from the first wait on, so one that happens between two waits for
the same events ends the second at once. A wait for other events forgets them. The port
takes one wait at a time: another for the same events fails, and one for other events
ends the first with no event. A handle set to skip the completion port on success is
declined. `serial_waits_report_line_events` covers the inbox driver.
[`COMMTIMEOUTS`](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-commtimeouts) ·
[`SetCommState`](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-setcommstate).

### USB bulk transfers

`usb::UsbBulk` (Linux) opens a device node under `/dev/bus/usb`, claims one interface and runs
bulk transfers through usbfs. It works outside the engine: usbfs puts every finished transfer
of an open device in one queue, so a single value owns the device, the buffers and that queue.
Its descriptor becomes *writable* when a transfer has finished, which the engine can wait for.

- **Claiming:** an interface with a kernel driver is refused with `EBUSY`. `UsbBulk` does not
  detach drivers, since that would cut off a mounted disk. Opening needs write access to the
  node, which udev rules usually give.
- **Partial transfers:** each result has the number of bytes moved, also after an error or a
  cancellation. `USBDEVFS_BULK`, the blocking request, drops that number on a timeout, so
  charon does not use it.
- **No timeout:** usbfs has none for these transfers. Cancel one to end it.
- **Reads** ask for whole packets, so that a device cannot send more than was asked for. A
  short packet ends a read.
- **Stalls** finish with `EPIPE`; `clear_halt` lets the endpoint go on.
- **Unplugging:** waiting transfers finish with an error (`ESHUTDOWN` on Linux 6.12). After
  them `next_completed` returns `ENODEV`.
- **Memory:** usbfs copies all data, and limits what all devices have in flight together
  (`usbfs_memory_mb`, 16 MB by default).

The `usb` kernel tests need QEMU's `usb-storage` and `usb-serial` devices without their kernel
drivers. Never run them on a disk in use.
`quic_over_usb_bulk_endpoints` needs the gadget of `tests/kernel/linux/usb_gadget.py` instead.

### Socket families and privileges

The [remaining family contracts](sockets.md#remaining-system-socket-families)
distinguish creation, setup and peer traffic. Linux may refuse an unloaded
protocol with `EAFNOSUPPORT` even if a module is installed. Darwin NDRV
requires privilege. Control connections bypass the readiness primary even
with the Unix pathname lookup opt-in. Kernel module loading, device attachment
and controller callbacks require a bounded route or an explicit opt-in.
A successful raw socket probe establishes neither compatibility with generic
socket operations nor safe privilege or cancellation behavior.

Each OS limits which socket families (`AF_*`) and socket types (`SOCK_*`)
it supports (`docs/sockets.md`):

- **Bluetooth:** RFCOMM is a stream on Linux and the supported BSDs, and
  Windows `AF_BTH` implements RFCOMM only. L2CAP is a sequenced-packet
  socket on Unix targets; Windows L2CAP and Bluetooth datagram sockets are
  not exposed. Address constructors reject RFCOMM channels above 30 and
  L2CAP PSMs with bit 0 clear or bit 8 set; zero requests automatic local
  assignment. Unix ABI addresses reverse the display-order device
  octets; Linux and FreeBSD encode L2CAP PSM/CID values in little-endian
  order, while NetBSD and DragonFlyBSD use host order. Windows uses
  `SOCKADDR_BTH`'s `port` for the
  RFCOMM channel. Kernel calls remain the capability probe, and Winsock
  checks `ConnectEx` and `AcceptEx` independently. Linux also creates
  L2CAP stream sockets. Charon does not, and refuses to name one
  (`Unsupported`), as its address would be read as RFCOMM's. Linux names the
  peer of a socket that is still connecting; the [carriers](quic.md#bluetooth)
  check that it is connected. When an adapter goes down, its own sockets fail
  at once (`ECONNABORTED` on Linux 6.18), but in one
  RFCOMM run the peer's receive was still pending 200 seconds later. Tests:
  `an_l2cap_stream_is_not_named_as_rfcomm`, `a_bluetooth_link_carries_quic`,
  `losing_the_adapter_ends_the_path`. Radio links on Windows and the BSDs
  still need the [kernel checklist](native-kernel-verification.md).
  [Linux Bluetooth sockets](https://man7.org/linux/man-pages/man7/bluetooth.7.html) ·
  [Windows Bluetooth and Winsock](https://learn.microsoft.com/en-us/windows/win32/bluetooth/bluetooth-and-winsock)
- **Packet and CAN addresses:** Linux `AF_PACKET` accepts `SOCK_RAW` for
  link-layer frames or `SOCK_DGRAM` for cooked packets; creating either
  requires `CAP_NET_RAW` and the kernel can refuse it with `PermissionDenied`.
  `PacketAddress` carries the network-order protocol and an optional positive
  interface index. Linux returns a variable-length `sockaddr_ll` with
  a 12-byte prefix followed by the reported hardware address. An all-interface
  bind has no hardware address. Linux `AF_CAN` supports typed raw, ISO-TP and J1939
  protocol/address layouts; `CanFrame::decode` rejects short, oversized and
  invalid-ID frames before exposing data. Its CAN FD codec describes the
  native FD layout and `CanXlFrame` the XL one. Only `quic::CanLink::open`
  enables `CAN_RAW_FD_FRAMES` or `CAN_RAW_XL_FRAMES`; elsewhere the caller
  does. NetBSD's
  `AF_CAN` boundary is limited to raw classical frames; `socket(2)` probes
  support and may return `Unsupported`. NetBSD's family value and sockaddr
  layout follow [`sys/socket.h`](https://github.com/NetBSD/src/blob/trunk/sys/sys/socket.h)
  and [`netcan/can.h`](https://github.com/NetBSD/src/blob/trunk/sys/netcan/can.h);
  Linux follows [`packet(7)`](https://man7.org/linux/man-pages/man7/packet.7.html)
  and [`can(7)`](https://man7.org/linux/man-pages/man7/can.7.html).
  `XdpSocket` opens `AF_XDP` sockets.
- **CAN transports:** an ISO-TP or J1939 write succeeds once the kernel has
  queued the PDU. If the peer never answers, the socket's next operation fails
  instead: on Linux 6.18 with `ECOMM` for ISO-TP and `EHOSTUNREACH` for J1939.
  The socket stays usable. The default receive queue held 222 raw frames of
  either 16 or 72 bytes there. J1939 reports the connected parameter group in
  both socket names, never the bound one. Tests:
  `an_absent_can_peer_costs_a_packet`, `losing_the_can_interface_ends_the_path`.
- **IEEE 802.15.4 sockets:** on Linux 6.8 `getsockname` and `getpeername` fail
  with `EOPNOTSUPP`. A bound datagram socket gets every data frame its interface
  accepts, broadcasts included, and connecting does not limit the source. Bind
  checks the PAN of a short address but not of an extended one, which then goes
  out as given. A write while the interface is down can succeed and lose the
  frame. After the interface is removed a write fails with `ENXIO`, while a
  waiting read and `SO_ERROR` report nothing. `quic::RadioLink::recv` checks
  each source. Tests: `frames_from_other_nodes_are_refused`,
  `only_a_short_address_needs_the_interface_pan`, `full_segments_fill_the_frame`,
  `losing_the_radio_interface_is_silent_to_a_reader`.
- **TIPC sockets:** connecting a `SOCK_DGRAM` or `SOCK_RDM` socket sets where
  it sends, not what it receives, and `getpeername` still fails with `ENOTCONN`.
  A packet to a socket that is gone or full vanishes unless the sender turned
  `TIPC_DEST_DROPPABLE` off. Then it comes back as an empty record whose source
  is that peer, with the reason only in `TIPC_ERRINFO`. An empty packet is
  never delivered. The end of a connection is reported once; later reads find
  nothing. Connecting completes when the server accepts. The wait can end with
  `EINTR`, even without a signal handler: this was seen just after the thread
  dropped an engine that used `io_uring`. The attempt goes on, so connect again
  until it succeeds or reports `EISCONN`. `quic::resolve_tipc` does so. Giving a
  node its identity changes the node in the address of every open socket. When
  the last link to a node fails, connections end at once and other sends fail
  with `EHOSTUNREACH` until it returns. `quic::recv_tipc` reports the reason and the
  source. Verified on Linux 6.8 and 7.3. Tests: `packets_come_back_from_a_full_peer`,
  `a_service_is_pinned_to_one_server_until_it_is_gone`,
  `a_closed_connection_is_reported_once`, `losing_a_tipc_node_ends_the_path`,
  `interrupted_waits_continue`.
- **Netlink user sockets:** the kernel refuses other ports' unicast to a
  connected `NETLINK_USERSOCK` socket with `ECONNREFUSED`, but delivers multicast
  from any port to one that joined the group. It passes messages without
  checking for an `nlmsghdr`. A send to a full peer fails with `EAGAIN` while
  the sender stays writable, so readiness never tells when to retry. A closed
  peer's port refuses sends only until another socket takes it.
  `quic::Netlink` refuses multicast and tells sockets on one port apart. Tests:
  `multicast_is_refused`, `a_full_peer_refuses_and_recovers`,
  `a_new_socket_on_the_peers_port_is_not_the_peer`.
- **Packet devices:** a Linux packet socket bound to one frame type gets frames of
  every VLAN that has no interface, with the tag already cleared. `quic::PacketSocket`
  therefore binds to all types, filters by program and reads the tag from
  `PACKET_AUXDATA`. A BPF device shows the frames its own host sends, so its
  filter checks both addresses. macOS and OpenBSD align BPF records to 4 bytes,
  FreeBSD and NetBSD to 8. NetBSD's `struct ifreq` is 144 bytes, and 32 elsewhere,
  so its `BIOCSETIF` differs. Tests: `other_frames_are_not_packets`,
  `a_vlan_interface_meets_a_tagged_link`, `requests_match_the_headers`.
- **Redox sockets and shared memory:** a Unix stream `connect` returns only once the
  listener accepts, so one thread cannot do both. The network stack has no IPv6. A
  `write` to an object from `shm_open` cuts it to the bytes written, and a mapping then
  fails, so keep its descriptor away from anything that writes. relibc logs to standard
  error. A `SIGKILL` can be lost: 1 of 15 sent right after the peer's first message had
  no effect, so repeat it until the process is gone. A process that started another one
  can hang: its only thread waits for a futex after the child has ended. This happened in
  4 of 45 runs of `quic_between_processes`, 5 of 30 of
  `a_killed_peer_hangs_up_its_doorbell`, and 5 of 10 of the whole library suite, in
  `doorbells_wake_the_other_process`. Those three tests are ignored there. Tests:
  `carrier_over_unix_streams`, `carrier_over_tcp`, `quic_through_two_mappings`.
- **Redox's monotonic clock:** it can step back by one timer tick. In a guest under QEMU
  TCG (image build 628), about 340 of 2 million successive readings were earlier than the
  one before, by up to 4.1 ms. A timer can therefore complete that much late.
  `fires_in_deadline_order_and_skips_cancelled` compares readings and is ignored there.
- **Tunnel devices:** NetBSD ignores `O_NONBLOCK` when a program opens `/dev/tun*`,
  so `quic::Tunnel` and `quic::Tap` also set `FIONBIO`. FreeBSD removes an
  interface's addresses when its device closes. NetBSD shows a BPF device every frame
  written to a tap twice, and QUIC drops the copy. Linux numbers `TUNSETIFF` as if it
  took an `int`, but it takes a `struct ifreq`. Tests: `quic_through_two_tunnels`,
  `quic_between_a_tap_and_its_interface`, `a_tunnel_loses_its_mtu_and_its_interface`.
- **Unix-domain addresses:** a path must fit `sun_path` with its NUL
  (108 bytes on Linux and illumos, 104 on macOS and the BSDs);
  `UnixAddress::path` refuses a longer one with `InvalidInput`. Linux
  also has abstract names, which have no file, keep every byte including
  trailing NULs, and exist only on Linux and Android
  (`UnixAddress::abstract_name`). Binding a path creates the socket file,
  so the pool runs it; `Inline` binds abstract names.
  Tests: `src/net.rs`, `unix_domain::an_abstract_name_binds_inline`.
- **Full Unix-domain backlog:** a non-blocking `AF_UNIX` stream
  `connect` to a listener whose backlog is full fails at once instead of
  reporting it in progress. Linux fails with `EAGAIN` (`WouldBlock`) on
  io_uring and epoll alike, and the same socket connects once the
  listener accepts. FreeBSD and macOS arm64 fail with `ECONNREFUSED`
  (`ConnectionRefused`) on kqueue. The macOS fixture uses a backlog of one
  because a zero backlog admitted more connections. Like any failed connect the effect is
  `Uncertain`. Test: `unix_domain::a_full_backlog_fails_the_connect_at_once`.
  Intel macOS and the other BSDs are *unverified*.
  [Linux `unix(7)`](https://man7.org/linux/man-pages/man7/unix.7.html)
- **Empty UDP message:** Darwin returns `EMSGSIZE` from `sendmsg` with
  zero iovecs. `SendMsg` passes one zero-length iovec for an empty
  payload so it sends an empty datagram on Darwin and Linux.
  Test: `datagram_messages::message_sends_one_datagram_and_returns_every_segment`.
- **UDP send segmentation:** Linux before 4.18 skips `SOL_UDP` send
  records in `ip_cmsg_send`, so a `UDP_SEGMENT` record would leave one
  large datagram instead of a refusal. `SendSegmentation::Offload` probes
  `getsockopt(SOL_UDP, UDP_SEGMENT)` before each send and refuses with
  `Unsupported` without sending when the option is unknown. Windows
  probes `getsockopt(IPPROTO_UDP, UDP_SEND_MSG_SIZE)` the same way.
  FreeBSD and macOS have no per-send segment size and refuse.
  Tests: `message::tests::offload_probe_refuses_without_the_option`,
  `datagram_messages`, and `iocp_offloaded_udp_message_splits_into_datagrams`.
  A Windows build without send offload is *unverified*.
  [Linux `udp(7)`](https://man7.org/linux/man-pages/man7/udp.7.html)
- **UDP transmit time:** Linux `__sock_cmsg_send` refuses an
  `SCM_TXTIME` record with `EINVAL` unless the socket enabled
  `SO_TXTIME`, and no option reports whether it did:
  `getsockopt(SO_TXTIME)` reads clock 0 and no flags both on a fresh
  socket and on one enabled on `CLOCK_REALTIME` (kernel 6.8 guest). So
  the engine cannot refuse earlier: `SendMsg::transmit_time` on such a socket
  fails with `InvalidInput` and sends nothing. Other systems have no
  per-send transmit time and refuse it with `Unsupported` before
  sending. Tests: `datagram_messages::linux::transmit_time_needs_so_txtime`,
  `datagram_messages::transmit_time_is_refused_off_linux`,
  `datagram_messages::linux::transmit_time_is_paced_by_etf` (io_uring
  and epoll on Linux 6.8 ARM64 via a software ETF qdisc).
  [Linux `net/core/sock.c`](https://github.com/torvalds/linux/blob/master/net/core/sock.c)
  (`__sock_cmsg_send`, `sk_getsockopt`)
- **UDP receive timestamps:** Linux sends `SCM_TIMESTAMPNS` with the
  old 32-bit or the 64-bit `timespec`, whichever matches the option
  number; the libc crate selects `SO_TIMESTAMPNS` to match its own
  `timespec`, and the decoder reads the fields by that layout's offsets
  and widths. The BSDs and macOS send `SCM_TIMESTAMP` with a `timeval`
  whose microsecond field is 8 bytes on FreeBSD and OpenBSD and 4 on
  NetBSD and macOS arm64, decoded the same way. Winsock accepts
  `SIO_TIMESTAMPING` and then reports a zero `SO_TIMESTAMP` counter for
  every loopback datagram (Windows 11 arm64 guest). Its VirtIO Ethernet
  adapter also returns `ERROR_NOT_SUPPORTED` from both interface timestamp
  capability queries. Windows supplies QPC ticks or NIC-clock ticks, which
  are different clock domains from the Unix realtime timestamp currently
  exposed by Charon. The Windows receive flag remains `Unsupported`.
  [Winsock timestamping](https://learn.microsoft.com/en-us/windows/win32/winsock/winsock-timestamping).
  Tests:
  `message::tests::receive_timestamp_is_decoded_and_bad_times_are_malformed`,
  `datagram_messages::receive_reports_hop_limit_traffic_class_and_time_only_when_enabled`,
  `windows_tests::iocp_reports_hop_limit_and_traffic_class_when_enabled`.
  32-bit Linux is *unverified*.
  [Linux timestamping](https://docs.kernel.org/networking/timestamping.html)
- **Socket error queue readiness:** Linux reports a queued error or
  transmit timestamp as `EPOLLERR`, which epoll delivers whatever the
  registered interest and repeats until the queue is drained (kernel 6.8
  guest). A `TransmitTimestamps` receive therefore wakes on epoll's
  `EPOLLIN` registration; io_uring waits for `POLLERR` when the receive
  carries `MSG_ERRQUEUE` (verified on 6.8; older kernels are
  *unverified*). A datagram receive waiting on a socket whose
  error queue is not drained wakes and finds no datagram, again and
  again, so read every report of a `TX_TIMESTAMP` socket. With
  `RX_TIMESTAMP` as well, each report also carries `SCM_TIMESTAMPNS`; the
  control buffer is sized for both. Test:
  `datagram_messages::linux::transmit_timestamps_report_each_send_from_the_error_queue`.
  [Linux timestamping](https://docs.kernel.org/networking/timestamping.html)
- **UDP hop limit and traffic class records:** the record widths differ.
  Linux reports `IP_TTL` and the IPv6 values as an `int` but `IP_TOS` as
  one byte; the BSDs and macOS report `IP_RECVTTL` and `IP_RECVTOS` as one
  byte and the IPv6 values as an `int`; Winsock reports every one as an
  `INT`. The decoder accepts one byte or a 32-bit integer up to 255.
  NetBSD and OpenBSD have no IPv4 TOS record, so `RECV_TRAFFIC_CLASS` on an
  IPv4 socket is refused with `Unsupported` before any option is set.
  Winsock refuses `setsockopt(IP_TOS)` with `WSAEINVAL` on the sender, so
  the Windows test reads a zero traffic class. macOS numbers
  `IPV6_RECVTCLASS` 35 and `IPV6_TCLASS` 36 under RFC 3542, not 57 and
  61 as on the other BSDs; the libc crate has the RFC 3542 values.
  Tests: `message::tests::hop_limit_and_traffic_class_take_the_first_complete_record`
  and the two receive tests above.
- **FreeBSD IPv4 UDP packet info:** `IP_SENDSRCADDR` accepts an address
  on a wildcard-bound socket. An explicitly bound socket can return
  `EINVAL` even when the address matches. `IP_RECVDSTADDR` returns four
  address bytes without an interface index. The ancillary header is 12
  bytes on arm64, with the payload aligned at offset 16.
  Tests: `datagram_messages`.
- **UDP control truncation:** Linux shortens `cmsg_len` when
  `recvmsg` cuts a control record short. Darwin can keep the full length
  even when fewer bytes were returned. `RecvMsg` preserves completed
  records, marks truncated control data and returns the copied payload.
  `ReceiveControl::Ignore` reports `NotRequested` whatever the flag says,
  since the caller asked for no packet info. Winsock reports `ERROR_MORE_DATA` for either
  truncation and can report a control length larger than the supplied
  buffer. IOCP retains the copied payload, uses `MSG_TRUNC` and
  `MSG_CTRUNC` separately and decodes at most the supplied control
  capacity. Tests: `message::tests::only_complete_packet_info_is_published`
  and `windows_tests::iocp_reports_control_truncation_and_ignores_unrequested_control`.
- **Unix-domain path lookup during `submit`:** see Q12.
- **Lost close on Windows `AF_UNIX` streams:** a `recv` or overlapped
  `WSARecv` that starts to wait just as the peer closes or shuts down can wait
  until it is cancelled, while the next receive reports end of stream at once.
  Seen without charon on Windows 11 ARM64 and Windows Server 2025 x64, about
  once in 300 to 8,000 closes timed to race. `WSAPoll` missed none of 58,000.
  The pool therefore waits in `WSAPoll` before it receives on such a socket.
  IOCP looks with `WSAPoll` when a receive starts to wait and again while it
  waits, after 1 ms and then twice as long each time, up to once a second. One
  look is not enough: on Windows Server 2025 the socket showed 17 lost closes
  only later. If the peer is gone, the driver cancels the receive and starts it
  again, which ends at once. A caller's cancel in between ends the operation. Pinned by
  `a_waiting_pool_receive_sees_a_racing_close` and
  `an_overlapped_receive_sees_a_racing_close`, which covers handle messages.
- **Stream-only `AF_UNIX` on Windows:** Windows implements `AF_UNIX` for
  `SOCK_STREAM` only; `SOCK_DGRAM` and `SOCK_SEQPACKET` are refused with
  `Unsupported` (`unix_domain::a_unix_datagram_socket_is_refused`).
  `ConnectEx` refuses an unbound socket (`WSAEINVAL`), and `AF_UNIX` has
  no automatic bind (binding the client would create a socket file), so
  IOCP connects with a blocking `connect` under Q12. A nonblocking
  `connect` returns `WSAEWOULDBLOCK` and completes later; a full backlog
  (`WSAENOBUFS`) and a path without a listener (`WSAECONNREFUSED`) fail
  at once (Windows 11 arm64, `a_unix_stream_binds_a_path_and_connects`). `AcceptEx` accepts with room for two
  `SOCKADDR_UN` addresses.
- **Hyper-V sockets on Windows:** without the Hyper-V socket driver
  creation fails with `WSAENETDOWN` and `NoEffect`. `ConnectEx` needs a bound
  socket, so IOCP binds one to `HV_GUID_ZERO`. Only the peer's address
  identifies a connection: a listener bound to `HV_GUID_LOOPBACK` reports
  `HV_GUID_CHILDREN`, and each connection gets new service GUIDs for the
  client's own name, which the accepted socket reports as its peer, and for
  the accepted socket's own name
  (Windows Server 2025, `hyperv::a_hyperv_stream_connects_and_names_each_end`).
- **Hyper-V sockets on FreeBSD:** the `hv_sock` module provides them on a
  Hyper-V guest and creation otherwise fails with `EAFNOSUPPORT`.
  `sockaddr_hvs` holds a port and no VM identifier, and the peer of an
  accepted socket is `HyperVAddress::PORT_UNKNOWN`. An unbound socket has no
  name (`Unsupported`). The kernel does not check whether a socket is already
  bound: a second `bind`, or `connect` on a bound socket, links it into the
  bound list twice and the next walk never ends. Charon checks first and
  refuses either with `InvalidInput`, which also applies to reconnecting a
  socket whose connect failed. Do not bind or connect a duplicate from another
  thread meanwhile (`hyperv::a_hyperv_socket_is_refused_or_binds_once`,
  [`hv_sock.c`](https://github.com/freebsd/freebsd-src/blob/releng/15.1/sys/dev/hyperv/hvsock/hv_sock.c)).
- **VM sockets have separate providers per type:** virtio and loopback carry
  streams and sequenced packets, VMCI carries streams and datagrams. Without
  a datagram provider, creating a datagram socket fails with `ENODEV`.
- **A VM-socket connect on io_uring reports `EALREADY` and still connects:**
  under load the kernel reissues a pending `IORING_OP_CONNECT` before the
  peer has answered, and `vsock_connect` then returns `EALREADY`. With four
  processes over `vsock_loopback`, 6,319 of 8,000 connects did so on Linux
  7.3.9 x86-64 and 2,069 of 8,000 on Linux 6.8 ARM64. All of them connected,
  and epoll had none. The driver
  keeps the operation, polls the socket and completes once it has an error
  or a peer, or is cancelled. If the caller already had a connect in
  progress, a new one to the same address waits for it and one to another
  address fails with `EALREADY`. A kernel link cannot wait for the poll, so a
  linked chain or link timeout with such a connect is `Unsupported`;
  `submit_graph` and `submit_portable_chain` run it in steps. To bound one,
  run a separate `Timeout` and cancel the one that loses.
  Tests: `a_vsock_connect_already_in_progress_is_polled_until_it_ends`,
  `vsock::a_vsock_connect_is_ordered_but_not_linked`,
  `vsock::a_vsock_stream_binds_connects_and_names_each_end`.
  [`io_connect`](https://github.com/torvalds/linux/blob/v7.0/io_uring/net.c),
  [`vsock_connect`](https://github.com/torvalds/linux/blob/v7.0/net/vmw_vsock/af_vsock.c)
- **A guest restart does not end a host's VM socket (Linux vhost):** after a
  reset the host's connection stays established and silent, for longer than
  180 seconds. The first write is accepted and lost, later ones fail with
  `EPIPE`, and reads then report an ordinary end of stream. One manual run
  each for stream and sequenced packet, Linux 7.3 host and Linux 6.1 guest
  under the same CID; a repeatable test belongs to the
  [kernel checklist](native-kernel-verification.md) (#42).
- **Privileged socket creation and binding:** `SOCK_RAW` (across IP,
  `AF_PACKET`, `AF_CAN`, `AF_NETLINK`, `AF_ROUTE`, `AF_NDRV`), `AF_XDP`,
  and privileged `AF_NETLINK` multicast/protocol sockets fail with
  `PermissionDenied` and `NoEffect` when required capabilities
  (`CAP_NET_RAW`, `CAP_NET_ADMIN`, `CAP_BPF`, root or `Administrator`)
  are missing.
- **No non-socket emulation:** an absent socket family (such as
  `AF_PACKET`/`AF_XDP` or `AF_CAN` on BSDs, macOS, Windows, Solaris or
  illumos) is compile-gated in Tiers 2–3 or refused as `Unsupported`,
  never emulated over `/dev/bpf*`, FreeBSD `Netmap` or STREAMS `DLPI`
  (P10).
- **`SendZeroCopy` per family:** `IORING_OP_SEND_ZC` does not run on
  every socket family (pinned as `Unsupported` for `AF_UNIX` and
  `AF_NETLINK`; `AF_CAN` and `AF_ALG` are treated alike and not tested) and returns
  `Unsupported` rather than falling back to a copying send unless
  `Quirks::COPY_ZERO_COPY_SEND` is set.
- **`RecvZeroCopy` kernel primitives:** `SyscallOp::RecvZeroCopy` models
  modern RX zero-copy mechanisms via `RecvZeroCopyMode` (`IoUringIfq` for
  Linux 6.15+ `IORING_OP_RECV_ZC` / `IORING_REGISTER_ZCRX_IFQ` /
  `IORING_REGISTER_ZCRX_CTRL` requiring NIC header-data split and flow
  steering, `DevmemTcp` for Linux 6.12+ `MSG_SOCK_DEVMEM` / `SCM_DEVMEM_DMABUF`,
  `TcpMmap` for legacy synchronous `TCP_ZEROCOPY_RECEIVE`, and `WinRio` for
  Windows `RIOReceive`). Linux `ZCRX_REG_NODEV` always copies in software and
  is excluded; Windows `WinRio` (`RIOReceive`) avoids per-I/O page-locking
  but does not guarantee NIC-to-user zero-copy receive and is likewise
  absent. Because no active driver implements an RX zero-copy kernel
  primitive yet, `Engine::supports(SyscallOpKind::RecvZeroCopy)` returns
  `false` and every submission returns `Unsupported` intact without degrading
  to a copying `Recv` (P10).

### Cross-process handle and buffer transfers

See the [socket catalogue](sockets.md) for the current routes.

- **Linux `SCM_RIGHTS` and `io_uring` bounds:** `SCM_MAX_FD` caps each
  message at 253 descriptors; `AF_UNIX` `SOCK_STREAM` requires at least
  one payload byte alongside ancillary data; `IORING_OP_SENDMSG_ZC` does
  not carry `SCM_RIGHTS` (`Unsupported` or `InvalidInput`); and `io_uring`
  enforces fd/GC rules against passing `io_uring` ring fds or fixed-file
  indices inside `SCM_RIGHTS` (`InvalidInput`).
- **Truncated descriptor results:** Linux io_uring and epoll and FreeBSD kqueue
  close every descriptor delivered with a truncated receipt. The
  `truncated_rights_close_every_delivered_copy` test verifies that no
  received copy keeps the peer open. With two descriptors queued and one
  entry free under `RLIMIT_NOFILE`, Linux delivers a truncated receipt.
  FreeBSD consumes the datagram and reports `EMFILE`; the completion
  reports `LimitReached` with `FailureEffect::Uncertain`. The
  `rights_at_descriptor_limit` test checks both outcomes and cleanup.
  A full system file table (`fs.file-max`, `ENFILE`) does not bound a
  receipt: it adds descriptors to files that already exist, so every
  right arrives (`rights_at_system_file_limit`, Linux 6.1, io_uring and
  epoll). The process descriptor `SO_PASSPIDFD` allocates at receipt
  is unverified at that limit. Both Linux
  routes close process descriptors attached by `SO_PASSPIDFD`.
- **Missing `MSG_CMSG_CLOEXEC` (macOS, Solaris, older illumos):** those systems
  lack atomic close-on-exec on `recvmsg`, so a post-hoc `fcntl(FD_CLOEXEC)`
  races a concurrent `fork`+`exec`. See Q13.
- **`getpeername` after the peer closed:** a Unix stream can still hold
  messages then. Linux 7.3 goes on naming the peer. macOS 27.3 and illumos
  answer `EINVAL`. FreeBSD 15.2, NetBSD 11.1, OpenBSD 8.0 and DragonFly 6.4
  answer `ENOTCONN`, as for a socket that never had one. Before a receive
  there, charon looks at the next byte with `MSG_PEEK` to tell the two
  apart; macOS needs no look. Test: `messages_of_a_closed_peer_arrive_before_the_end`.
- **XNU `msg_control` truncation (macOS):** sending more `SCM_RIGHTS`
  descriptors than fit in the receiver's control buffer can leak excess
  descriptors into the receiver's descriptor table instead of closing
  them. Q13 covers this effect too.
- **Windows handles and sockets:** `WinHandleReceive` binds a T2
  ownership vouch to the registered transport. Winsock socket transfer
  also requires Q14.
  [Socket catalogue](sockets.md#5-cross-process-handle-descriptor-and-buffer-transfer-sendhandles-recvhandles)
- **Shared buffer views (`HandleSource`):** zero-copy cross-process
  buffers pass as `HandleSource`. `MemfdRange` on Linux and FreeBSD
  keeps its extent valid with a permanent shrink seal. Views via `MemMap` are
  `KernelOnly` (Native), write+shrink-sealed `ReadOnly` (Native), or `vm::Vouch` (T2 `unsafe`), never as safe
  `CpuAccessible`/`CpuWritable` memory (P1).
- **Linux DMA-BUF:** `DmaBuf::from_exported` requires a T2 vouch that the
  supplied descriptor is a real DMA-BUF. `DmaMapping` brackets mapped access
  with `DMA_BUF_IOCTL_SYNC` and grants `KernelSource` by default. Cache
  synchronization does not exclude other accessors. `DmaMapping::vouch`
  (T2) requires the caller to exclude all other access, wait for device
  work and establish initialized, ordinary CPU-accessible memory (P1).
  Use `finish` to check END before submitting device work. Drop attempts
  END and unmaps, but cannot report errors.
- **Non-pinnable Linux memory:** `SecretMemory` uses `memfd_secret` with
  close-on-exec and fork exclusion. It permits ordinary copying calls but
  refuses direct-file I/O and zero-copy send before submission. The kernel
  refuses page pinning; the constructor is subject to the memlock limit.
- **Large pages and NUMA:** slab requests for `Huge` or `Giant` use an
  exact page size or fail. Transparent huge-page advice preserves `Base`.
  Linux binds future allocation to a requested node; Windows sets a
  preference that can fall back to another node. `numa_node()` reports
  the requested node, not an observation of physical placement. A Linux
  hugetlb mapping reserves pages from the global pool, not the bound
  node, so a node without free huge pages would raise `SIGBUS` on first
  touch. `Slab::new_on_node` therefore populates `Huge` and `Giant`
  slabs with `MADV_POPULATE_WRITE` after `mbind` and reports the
  shortage (`EFAULT`) as `OutOfMemory`; before Linux 5.14 it refuses
  them as `Unsupported`. Tested: `numa_huge_pages_are_exact_or_out_of_memory`
  (node 0); the shortage needs a multi-node host.
- **FreeBSD large-page slabs:** `shm_create_largepage` objects are mapped
  shared, so the slab marks the mapping `minherit(INHERIT_NONE)`: a
  forked child gets no mapping and cannot reach the slices
  (`freebsd_largepage_slab_is_not_inherited`).
- **DAX:** Linux `Reservation<KernelOnly>::with_dax` admits only file maps
  accepted with `MAP_SHARED_VALIDATE | MAP_SYNC`. It preserves the
  kernel-only memory contract and fails without replacing the range when
  the file does not support DAX. It grants no CPU persistence guarantee.
- **Windows sections and external device handles:** `MemorySection` has
  kernel-only shared mappings by default. `SectionMapping::vouch` requires
  exclusive access (T2). `DeviceMemoryHandle::from_exported` requires an
  owned NT handle and a stable, caller-verified memory extent (T2).
  AWE, large pages and explicit nonpageable allocation require sufficient
  physical memory and the lock-pages privilege. AWE exposes its CPU address
  only in the mapped state, with no contiguity guarantee.
- **macOS shared memory:** IOSurface locks bound synchronized access but
  do not exclude other readers or writers. Mach memory entries and shared
  Metal buffers can also have other accessors. Their CPU vouches require
  initialized, exclusive ordinary memory and completion of device work (T2).
  Mach and Objective-C object adoption requires a live owned right or
  retained reference and a valid extent (T2). Intel macOS supports explicit
  2 MiB superpages. Apple Silicon refuses the XNU superpage flag.
- **System V and netmap:** `SystemVMemory::vouch` and `NetmapBuffer::vouch`
  require exclusive ordinary CPU access and a valid initialized extent (T2).
  The netmap owner holds extra buffers outside kernel rings and restores the
  free list on teardown. Outstanding leaked buffers retain the allocation.
- **External memory and IOMMUFD:** external owner/address adoption and direct
  CPU access require the caller's ownership, initialization and synchronization
  obligations (T2). IOVA mappings retain their IOAS. Stop device use before
  release, and retain backing memory when unmapping cannot be established.

### Message queues

[`quic` carriers](quic.md#message-queues) use these queues in pairs. Each system has
limits of its own, which show when a queue is made.

- **POSIX queues:** Linux refuses unprivileged queues above `fs.mqueue.msg_max`
  messages (10) or `fs.mqueue.msgsize_max` bytes with `EINVAL`. FreeBSD defaults
  to 1024-byte messages. `PosixQueues` asks for 8 of 1200 bytes. Without
  `mqueuefs` FreeBSD ends a process that calls a queue function with `SIGSYS`,
  while `sysconf(_SC_MESSAGE_PASSING)` still reports support. `PosixQueues`
  reads `p1003_1b.message_passing` first and returns `Unsupported`. An unlinked
  queue works on for those who have it open, so nothing reports a dead peer.
  Tests: `queues_are_unsupported_without_the_module`,
  `a_low_system_limit_is_refused_at_creation`,
  `stale_names_are_refused_until_removed`, `a_killed_peer_leaves_a_full_queue`.
- **System V queues:** macOS and FreeBSD let a queue hold 2048 bytes by
  default. All queues of the system together hold 40 messages, or 13 of 1200
  bytes. A send to a full system fails with
  `EAGAIN` as one to a full queue does. A message above `msgmax` fails with
  `EINVAL`, and so does a call on a removed queue. `SystemVQueues::create`
  therefore sends itself one packet, and takes a later `EINVAL` for a removed
  queue. A read without `MSG_NOERROR` leaves a message that is too long at
  the head of the queue for good. `SystemVQueues` cuts and refuses it. The
  queues have no descriptor and outlive their processes. Tests:
  `foreign_messages_are_refused_one_by_one`, `a_removed_queue_ends_the_path`.
- **Mach ports:** a send that times out hands the message back with one more
  reference to the destination. A plain message can carry a reply right, and a
  complex one rights and memory, which the receiver owns once it has read
  it. `MachPorts` releases all of them. Tests: `no_right_is_leaked`,
  `unexpected_rights_are_released`.
- **Mailslots:** Windows sets no limit on waiting messages. 200,000 of 1200 bytes
  were accepted without an error. `Mailslots::send` reads the count with
  `GetMailslotInfo`, which works on the writer's handle although only the
  owner's is documented, and stops at 16. A failure there refuses the send.
  Windows ignores share modes here, so a slot can have several writers. The limit
  of 424 bytes applies to messages to other computers and domains, which the
  fixed `\\.\mailslot\` prefix rules out. Tests: `quic_and_limits`,
  `another_writer_neither_breaks_the_path_nor_lifts_the_limit`.

### Zero-byte receives on receive streams

A receive that returns zero bytes means different things by socket type.
`submit_recv_stream` reads `SO_TYPE` once, before any backend starts:

- **Message sockets (`SOCK_DGRAM`, `SOCK_RAW`, `SOCK_RDM`):** zero bytes
  are an empty message, delivered as an empty `StreamItem::Recv` (no
  buffer, `buf_id() == None`), and the stream goes on. `io_uring` ends a
  multishot receive on a zero-byte result (observed on Linux 7.3: no
  `IORING_CQE_F_MORE`, no buffer selected), so the engine starts it
  again under the same slot, falling back to single-shot receives where
  it is declined. Each zero-byte result is one event for the caller,
  never a silent re-arm, so a socket that kept reading zero bytes would
  pace with the caller rather than spin the engine. Observed on raw
  sockets only (Linux 7.3): after `shutdown(SHUT_RD)` a connected UDP
  socket's blocking receive returns zero and its non-blocking one
  `EAGAIN`, and a Unix datagram socket returns `EAGAIN`; the engine's
  receive path on a shut-down socket is not exercised by a test.
- **`SOCK_SEQPACKET`:** an empty record and a closed peer both read as
  zero bytes, and nothing tells them apart. Zero bytes end the stream
  (`Completed(0)`), so an empty record ends it too; treating zero as a
  record would never end a stream whose peer closed. No opt-in: the
  other answer loops forever.
- **Byte streams, pipes, anything else, or a type that cannot be
  read:** zero bytes are the end.

Pinned by `recv_stream_delivers_empty_datagrams_and_goes_on`,
`recv_stream_restart_after_empty_datagram_falls_back`,
`recv_stream_cancel_racing_an_empty_datagram_ends_once`,
`recv_stream_seqpacket_ends_at_zero_bytes` and
`zero_read_tells_message_sockets_from_the_rest`.

### Windows completion-port sockets

The completion port runs `Accept` through `AcceptEx` and `Connect` through
`ConnectEx`, each fetched from the socket's provider with
`SIO_GET_EXTENSION_FUNCTION_POINTER`. Neither leaves the socket usable on
its own: the driver sets `SO_UPDATE_ACCEPT_CONTEXT` on an accepted socket
and `SO_UPDATE_CONNECT_CONTEXT` on a connected one before reporting
success, and a failed update fails the operation (an accepted socket is
then closed). `AcceptEx` needs a socket of the listener's family, which
the driver creates for each accept and closes unless it succeeds.

| Behaviour | Windows | Charon |
|---|---|---|
| `ConnectEx` on a socket never bound | Fails with `WSAEINVAL` | Binds it to its family's wildcard address and port 0 first, as `connect` does; the bind stays if the connect fails, which `Connect`'s `Uncertain` failure effect already covers |
| A handle's completion-port association | Lasts until removed | `Engine::unregister` and `Engine::detach` remove it (`FileReplaceCompletionInformation`, Windows 8.1 and later), so the handle registers again, here or with another engine |
| A connect to a loopback port nothing listens on | Retries the handshake before reporting refusal | Fails with `ConnectionRefused` after about two seconds |

Tested on Windows Server 2025 over IPv4 and IPv6 loopback
(`accept_meets_connect`, `a_refused_connect_fails`,
`a_pending_accept_cancels_and_drains`,
`a_socket_registers_again_after_unregister`,
`a_detached_socket_moves_between_engines`).

### Blocking descriptors on event ports

illumos and Solaris event ports report readiness without a byte count, and
`read(2)` and `write(2)` take no per-call flag that refuses to wait. A
transfer on a blocking pipe or terminal could therefore block the engine
thread after a readiness event (P6), where Linux uses `RWF_NOWAIT` and
kqueue the reported amount.

| Case | Default | Alternative |
|---|---|---|
| Pipe, terminal or other descriptor in non-blocking mode | Event ports | – |
| Socket `Recv`, `Send`, `SendMsg` or `RecvMsg` | Event ports, with `MSG_DONTWAIT` | – |
| Socket `Accept` or `Connect` | Event ports, after registration sets `O_NONBLOCK` (Q8) | – |
| Blocking pipe or terminal | Declined by the port; the pool refuses peer-dependent work, so the submit fails with `Unsupported` and the operation comes back | Set `O_NONBLOCK`, or opt into `Quirks::POOL_MAY_WAIT` (T1, P8) |

The mode is checked when the operation starts. Clearing `O_NONBLOCK` on the
open file while an operation waits can block the engine thread; the caller
must not do that. Tested on OmniOS r151060
(`event_ports_take_only_transfers_that_cannot_block`).

### Child waits on event ports

Event ports have no source for processes. `WaitChild` opens `/proc/PID/psinfo`
and associates it: the port reports `POLLHUP` once the process ends. illumos
and Solaris report the same hangup when the process executes a set-user-ID
program, and at the start of an exit, before the child can be reaped. The
driver therefore asks `waitid(2)` with `WNOHANG` after each hangup. If the
child still runs, it associates the file again after 1 ms, because a file that
has hung up reports at once.

The wait keeps P1 to P10 and needs no opt-in. It costs one descriptor for each
waiting child. A child that something else reaped fails with `ECHILD`. The
`/dev/poll` primary has no route. Tested on OmniOS r151060
(`tests/kernel/illumos/engine/children.rs`); on Solaris only compiled.

### File events on event ports

`WatchVnode` on illumos uses `PORT_SOURCE_FILE`, which takes a name. The port
tells a rename or a delete apart only under the file's real name, so a watch
looks that up in `/proc/self/path` and checks, before and after it associates,
that the name still leads to the same file. A file
for which `/proc` has no name is `InvalidInput`: one without a name, and
sometimes one that had several and lost or changed one. A name that went to
another file meanwhile fails with `WouldBlock`. Observed on OmniOS r151060, on ZFS and tmpfs:

| Change | Reported as |
|---|---|
| Write | `WRITE`, `ATTRIB` |
| `chmod`, add a hard link | `ATTRIB` |
| Rename | `RENAME` |
| Unlink the name, or rename another file over it | `DELETE` |
| `ftruncate(3C)` in either direction | nothing |

The missing truncation relaxes P10, so the watch needs
`Quirks::WATCH_MISSES_TRUNCATION`. `EXTEND` and `LINK` have no event, and a
watch that asks for one is `Unsupported`. `DELETE`, `RENAME` and `REVOKE` end
every watch, requested or not. Pinned by `tests/kernel/illumos/engine/watch.rs`.

## Q16: alertable waits

`ReadFileEx` and `WriteFileEx` report through an asynchronous procedure call
(APC), which Windows runs only while the thread that started the transfer waits
alertably. Such a wait runs every APC queued to the thread, also those the
application queued with `QueueUserAPC` or its own `ReadFileEx`. Without the flag
the engine never waits alertably and leaves them queued.

With `Quirks::ALERTABLE_WAITS`, the `WinApc` backend starts beside IOCP and the
engine's blocking waits become alertable. The application's APCs then run inside
`wait`, on the engine's thread, and must not expect otherwise. The reverse also
holds: an alertable wait of the application's runs the engine's routines, which
record the result for the engine's next wait. Pinned by
`tests/kernel/windows/engine/apc.rs`.

## Q7: file map or unmap may lose granules

Linux `mremap(2)` can return `ENOMEM` before or after unmapping the
destination. With `CONFIG_ANON_VMA_NAME`, Charon uses each reservation's
`PR_SET_VMA_ANON_NAME` name in `/proc/self/maps` to recognize an intact
reservation and return `LimitReached` with `NoEffect`. Without names,
file maps require `Quirks::MAP_MAY_LOSE_GRANULES`.

On macOS, FreeBSD, DragonFly BSD, NetBSD and OpenBSD, both `MemMap` and
`MemUnmap` require the flag. OpenBSD has no unified buffer cache: `read(2)`
on the file sees bytes written through the mapping only after `MemUnmap`
(probed on an OpenBSD 8.0 snapshot). A write to that file from a mapped page
that nothing touched yet fails with `EFAULT` there. The pool checks that the target is a regular file open for
reading and writing before mapping it into a `KernelOnly` reservation.
It restores anonymous, inaccessible pages on unmap. Fixed replacement can
remove the old mapping before returning an error. A fixed replacement that fails
with `ENOMEM` on DragonFly may already have removed the old mapping
(*unverified*: no reproducer at the map-entry limit yet); like any failed
replacement it is `Uncertain` and poisons the range. See the
[XNU VM implementation](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/vm/vm_map.c)
and [FreeBSD VM implementation](https://github.com/freebsd/freebsd-src/blob/releng/15.1/sys/vm/vm_map.c).

P10 requires refusal without damage at a limit. Where Q7 is required,
the default is `Unsupported` at submit with ownership returned. On an
ambiguous failure after admission, the result is `Uncertain`. Charon
poisons the range and leaves its address space alone on teardown.

Linux tests exercise the name probe, safe recovery and poisoning.
`file_mapping_round_trip` covers the default, opt-in and use of a
live slice. `kqueue_file_mapping_poisoned_on_freebsd_address_limit`
exercises native map and unmap failures. Other native coverage is
tracked in the [kernel checklist](native-kernel-verification.md).

## Q8: a socket's blocking mode is shared by its duplicates

Readiness drivers require non-blocking sockets. `O_NONBLOCK` belongs to the
open file description, so duplicates, including those passed to another
process, observe mode changes. A caller reading a duplicate can receive
`WouldBlock` while the registration is live.

Epoll, kqueue and event ports set the mode at registration when needed. Every engine
must share one `ProcessControlBlock`. Its per-socket count covers registrations,
in-flight accept/connect requests and detached parcels until adoption or drop.
Only the final release restores a mode Charon changed. Other processes cannot
participate in this count. Pipes, terminals and sockets already non-blocking
before registration retain their original mode.

| System | Socket identity and limits |
|---|---|
| Linux, DragonFly | Device and inode from `fstat`. Linux IP and Unix socket identities have tests. |
| FreeBSD | `fcntl(F_KINFO)` supplies `kf_sock_pcb`. Missing or forbidden lookup prevents changing a blocking socket. |
| macOS | `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)` supplies a salted 64-bit hash in `soi_so`. A hash collision could restore a live socket's mode prematurely. Sandbox restrictions can prevent lookup. |
| Other Apple targets | Registering a blocking socket on kqueue is `Unsupported`. |
| illumos, Solaris | Device and inode from `fstat`. OmniOS r151060 gives distinct inodes to IPv4, IPv6 and Unix-domain sockets and a shared inode per duplicate; Solaris is unverified. |
| NetBSD, OpenBSD | Device and inode from `fstat`, which numbers Unix-domain sockets only (`unp_ino`). Registering a blocking internet socket is `Unsupported`. Native NetBSD 11.1 runs show distinct Unix socket inodes, a shared inode per duplicate and inode 0 for IPv4; OpenBSD is unverified. |

Callers may supply already non-blocking sockets where lookup prevents a mode
change. Native macOS and FreeBSD tests cover duplicate, distinct IPv4 and
Unix socket keys. Other families remain unverified. Registration, teardown,
detach/adopt, parcel drop and borrowed accepts have tests. Readiness pair
tests check shared flags and independent counts for duplicate registrations,
and two distinct blocking sockets each restored on release. On XNU, two
blocking descriptors with equal keys are refused because the key is hashed.
If the second flag change fails, the first is undone; if that undo fails,
the refused parcel keeps the first claim. Neither failure path has a test.
Kani proves `join_and_leave_count` and `pair_claims_fit_exactly_if_neither_count_overflows`. The connect
hold lacks a dedicated test.

### Direct I/O: Apple `F_NOCACHE`, mode probing, and filesystem support

- On Apple, `F_NOCACHE` sets the open file description’s `FNOCACHE` bit,
  visible through `F_GETFL`. Charon reads it when registering or borrowing
  a descriptor and probes alignment for direct storage. Duplicates share
  the mode. Independent opens of the same inode retain their own mode.
  The macOS test `direct_mode_follows_the_open_file_description` checks
  all three descriptors as the flag is set and cleared.
  [XNU fcntl implementation](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_descrip.c),
  [XNU file status flags](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/fcntl.h).
- On Linux, packet-mode pipes created with `pipe2(O_DIRECT)` also carry
  `OFlags::DIRECT` in `F_GETFL`; `probe_direct` checks `fstat` for
  `RegularFile | BlockDevice` so pipes never masquerade as direct storage.
  Older Linux `tmpfs` instances reject `O_DIRECT` at `openat` with `EINVAL`
  (`ErrorKind::InvalidInput`, returning `KernelPath` intact), while newer
  kernels (observed on Linux 7.3) permit `O_DIRECT` on `tmpfs` and populate
  `STATX_DIOALIGN`.
- Mode exclusivity (P10): `ReadDirect` / `WriteDirect` reject non-direct
  descriptors with `InvalidInput` (never silently falling back to
  `RWF_DONTCACHE` or cached I/O), and registered direct descriptors reject
  cached `Read`, `Write`, `Transfer`, and cached seekable graph transfers
  with `InvalidInput` so callers cannot bypass `DirectAlign` validation.

## Q11: a raw control may wait for another party

`F_SETLKW`, `F_OFD_SETLKW` and Apple's `F_FULLFSYNC` and `F_BARRIERFSYNC`
can wait without bound: a lock is released only when its holder lets go.
The table marks them as able to wait, so they never run `Inline`. A
command outside the table and any `ioctl(2)` request are taken to wait.
Raw controls go through `RawFcntl` and `RawIoctl`.

| Choice | Behaviour | Cost |
|---|---|---|
| Refuse (default) | No backend takes the call: `Unsupported`, returned intact | No waiting locks, unknown commands or `ioctl` requests through the engine |
| `Quirks::RAW_CONTROL_MAY_BLOCK` | The pool runs the call on a registered target | A command that waits holds a worker, cannot be stopped once running, and holds up teardown |

The pool takes `RawFcntl` only on a registered target and calls it on the
engine's own descriptor. A borrowed one would be duplicated, and closing
the duplicate releases every record lock the process holds on the file.
The default refusal and the opt-in, with a lock held through a second open
file description, are tested on every Linux primary. As for Q5, workers
shared through `ProcessControlBlock::with_shared_pool` never run calls that
may wait; with the flag they go to the engine's own workers
(`work_that_may_wait_needs_local_workers`).

## Q12: a Unix-domain connect looks its path up during `submit`

epoll and kqueue start a connect on the engine thread, and io_uring's
first non-blocking attempt runs inside `io_uring_enter`. For a
Unix-domain path the kernel resolves the path in that call, so a path on
a stalled network file system holds the engine thread (P6). Windows
IOCP cannot connect an unbound `AF_UNIX` socket with `ConnectEx`, so it
runs a blocking `connect` during `submit`, waiting with `WSAPoll` on a
nonblocking socket; the wait ends when the listener's backlog takes the
connection. The Unix pool can connect off the engine thread with
`Quirks::POOL_MAY_WAIT`, including a path lookup; only local workers may
wait. An abstract name has no path and is not affected.

| Choice | Behaviour | Cost |
|---|---|---|
| Refuse (default) | No backend takes a connect to a path: `Unsupported`, returned intact, the socket unconnected | Unix-domain stream and datagram sockets connect only to abstract names (Linux and Android), or outside the engine |
| `Quirks::UNIX_PATH_CONNECT_MAY_BLOCK` | The primary connects to paths as to any address | A stalled lookup holds the engine thread inside the call that started the connect |

The gate is in the engine, before any primary sees the request, and covers
linked submissions too (`a_linked_path_connect_needs_q12`, io_uring). Both
sides are tested on Linux io_uring and epoll, on FreeBSD and macOS arm64
kqueue (`unix_domain::a_path_connect_needs_q12`), and on Windows 11
arm64 IOCP (`a_path_connect_needs_q12` refused,
`a_unix_stream_binds_a_path_and_connects` connected). Linux tests abstract-name
connect without the flag (`an_abstract_name_connects_without_q12`).

## Q13: macOS marks received descriptors close-on-exec after `recvmsg`

macOS has no `MSG_CMSG_CLOEXEC`. Descriptors from an `SCM_RIGHTS` record
arrive inheritable, and a concurrent `fork` + `exec` in another thread
can pass them to a child before `fcntl(FD_CLOEXEC)` runs (P10). When a
peer sends more descriptors than fit in the control buffer, XNU may also
leave the excess open in the receiver, where the engine cannot see or
close them.

| Choice | Behaviour | Cost |
|---|---|---|
| Refuse (default) | kqueue and `poll` on macOS decline `RecvHandles` before reading: `Unsupported`, the queued message and its descriptors untouched; `Engine::supports` reports false | Receive descriptors outside the engine |
| `Quirks::RECV_HANDLES_LATE_CLOEXEC` | `recvmsg` without `MSG_CMSG_CLOEXEC`, then `FD_CLOEXEC` on every delivered descriptor; a failed mark turns the receipt into `Truncated` and closes all of them | The inheritance window above, and possible excess descriptors on control truncation |

`quic::recv_unix` applies Q13 before reading on macOS. A plain datagram
receive without control storage can install unreachable descriptors on
XNU. The helper drains and closes delivered rights and rejects the data.
The inheritance window before close and excess-rights risk on truncation
remain. `local_receive_discards_unwanted_rights` checks default refusal,
descriptor count and pipe closure in an isolated process.

The `RecvHandles` gate is in the engine, before any primary sees the request, and
covers linked submissions. `EMFILE` and `ENFILE` report an unknown
effect, as on FreeBSD. Other systems receive atomically and ignore the
flag; the Linux and FreeBSD receive tests run with it set.

Solaris has no `MSG_CMSG_CLOEXEC` in the `libc` crate and takes the same gate.
illumos has it. An older illumos kernel ignores flags it does not know, so each
engine sends itself one descriptor when it starts and checks its
`FD_CLOEXEC`. If it is missing, or the probe fails, the gate applies.
`receive_needs_no_q13_where_the_kernel_closes_on_exec` covers a current kernel;
no older one was tested.

`receive_without_q13_refuses_before_reading` and the receive tests under
`each_q13` cover both sides on macOS arm64 kqueue in debug and release.
`q13_truncation_closes_every_reported_descriptor` compares the engine's
descriptor count with direct `recvmsg` in an isolated child. Excess
copies that XNU omits from the buffer stay bounded to that child.
The inheritance window is a race and has no deterministic test.

## Q14: Winsock socket transfer can leave an inheritable or open copy

`WSADuplicateSocketW` creates a copy in the target process. Windows Server
2025 x64 and Windows 11 ARM64 kept it inheritable after `WSASocketW`
despite the requested no-inheritance flag. IOCP clears inheritance as
soon as it adopts the socket. A concurrent process launch can still
inherit it before that clear. The sender has no documented provider
operation to close an undisclosed socket copy after an interrupted send.

| Choice | Behaviour |
|---|---|
| Refuse (default) | A send containing sockets or a socket-capable receive returns `Unsupported` before touching the stream. Ordinary handles still transfer. |
| `Quirks::WINDOWS_SOCKET_TRANSFER_MAY_LEAK` | Transfer provider records with `WSADuplicateSocketW`. An undisclosed provider copy after an interrupted send reports `Uncertain`. It can stay open until the target process exits. |

Both settings run in the Windows ARM64 two-process fixture
`iocp_socket_transfer_requires_q14_and_preserves_mixed_order`. It checks
intact refusal, source ordering, clearing inheritance at adoption and
datagram delivery through the received socket.

## Kernel TLS (Linux and FreeBSD)

Direction-specific kTLS preserves P1–P10 without an opt-in; when a kernel
refuses TX, RX or both, the graph planner falls back independently per
direction to the software TLS 1.3 AEAD route.

| Aspect | Linux | FreeBSD |
|---|---|---|
| Host availability probe (`HardwareCaps::KTLS`) | Attaching `TCP_ULP` `"tls"` on a probe TCP socket (requires `tls` kernel module loaded) | `sysctl kern.ipc.tls.enable != 0` |
| Per-descriptor TX/RX probe (`Engine::descriptor_tls`) | `getsockopt(SOL_TLS, TLS_TX / TLS_RX)` with 4-byte `struct tls_crypto_info` header (never copies key bytes out of the kernel) | `getsockopt(IPPROTO_TCP, TCP_TXTLS_MODE / TCP_RXTLS_MODE) != TCP_TLS_MODE_NONE` |
| Enabling a direction (`Engine::enable_ktls`) | `TCP_ULP "tls"` then `SOL_TLS` `TLS_TX` / `TLS_RX` (AES-GCM splits the 12-byte RFC 8446 IV into 4-byte `salt` + 8-byte `iv`; ChaCha20-Poly1305 puts all 12 bytes in `iv`) | `IPPROTO_TCP` `TCP_TXTLS_ENABLE` / `TCP_RXTLS_ENABLE` with `struct tls_enable` |
| TX record-type ancillary message | `cmsg_level = SOL_TLS`, `cmsg_type = TLS_SET_RECORD_TYPE`, 1-byte `u8` | `cmsg_level = IPPROTO_TCP`, `cmsg_type = TLS_SET_RECORD_TYPE`, 1-byte `u8` |
| RX record-type ancillary message | `cmsg_level = SOL_TLS`, `cmsg_type = TLS_GET_RECORD_TYPE`, 1-byte `u8` | `cmsg_level = IPPROTO_TCP`, `cmsg_type = TLS_GET_RECORD`, 6-byte `struct tls_get_record` (`tls_type` at byte 0, big-endian `tls_length` at bytes 4..6) |
| Authentication failure error | `EBADMSG` normalized to `ErrorKind::InvalidData`; engine wipes output buffer and returns `len == 0` | `EBADMSG` normalized to `ErrorKind::InvalidData`; engine wipes output buffer and returns `len == 0` |

Refusal of `enable_ktls` (for example `ENOENT` when `tls.ko` is not loaded on
Linux, or `ENOPROTOOPT` / `EOPNOTSUPP` when `kern.ipc.tls.enable == 0` on
FreeBSD) leaves the descriptor's `KernelTls` state unchanged so the software
AEAD route handles that direction. TX zero-copy and pipe-splice optimizations
remain TX-only: descriptors with RX kTLS active never fuse into RX `Splice`
(`transfer_end_to_end` and `node_splice_flags` keep them on `Recv`/`FusedTlsRecv`
so control records are never lost). On a short TLS record send (partial TX I/O),
the graph enforces `Expect::Bytes(expected_len)` so dependent nodes are
cancelled with `CancelEffect::NoEffect` instead of corrupting record framing.

## Q15: fixed decommit may lose its granules

On kqueue systems, illumos and Redox `DECOMMIT_MAY_LOSE_GRANULES` replaces the committed span
with a private anonymous no-access mapping. Recommit restores access at
the same address with fresh zeroed pages. A failed fixed replacement may
have removed the old mapping. The engine reports `Uncertain`, poisons the
span and excludes it from future use and teardown unmaps. The default
returns `Unsupported` before changing the reservation.
[XNU VM map](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/vm/vm_map.c) ·
[FreeBSD VM map](https://github.com/freebsd/freebsd-src/blob/releng/15.1/sys/vm/vm_map.c)
