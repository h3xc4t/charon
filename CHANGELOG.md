# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before
1.0, a minor version may break the API.

The release workflow takes a version's notes from its section here, so a
section `## [x.y.z] - YYYY-MM-DD` must exist before the tag `vx.y.z` is
pushed (docs/releasing.md).

## [Unreleased]

### Added

- `task::EngineThread` runs an engine on a thread of its own. The futures of its `Handle` are `Send`
  and `'static`, so Tokio, smol, compio and monoio can spawn tasks that use them.
- `task::fs`, `task::net`, `task::process` and `task::time` have files, TCP, UDP and Unix-domain
  sockets, pipes, children and timers for those tasks. Reads and writes take owned buffers.
- `task::io::Buffered` implements `AsyncRead`, `AsyncBufRead` and `AsyncWrite` of `futures-io`
  (feature `futures`) and of Tokio (feature `tokio`). With `futures` the streams of connections,
  chunks, datagrams and ticks implement `futures_core::Stream`.
- Unix: `task::drive_on_tokio` and `task::drive_on_async_io` run an engine in a task, without a
  thread between it and the executor. The feature `tokio` now also enables `net` and `time` of Tokio.
- `Error` and `task::io::Failure` convert into `std::io::Error`.
- Windows: `SetOption` takes options of Hyper-V sockets (`WindowsOption::HyperV`) and of RFCOMM
  sockets (`WindowsOption::Bluetooth`).
- FreeBSD: `SetOption` takes options of L2CAP sockets (`FreeBsdOption::L2cap`).
- Linux: `BluetoothOption` has `SendMtu`, `ClassicReceiveMtu` and `DeferSetup`, and
  `XdpSocket::set_transmit_budget` sets how many frames one send copies.
- Windows: `OpenSetup::with_pattern` tells the system the order in which a file will be read.
- `Engine::peer_identity` tells which process, user and group hold the other end of a
  Unix-domain stream.
- Linux: `PacketTransmitRing::open_skipping` makes a ring that drops a frame the interface
  cannot send and goes on with the next.
- Apple systems and FreeBSD: `OpenResolve::BENEATH` keeps an open inside its directory, and
  on Apple systems `NO_SYMLINKS` refuses every symbolic link.
- Apple systems: `AppleOption::ConnectTimeout`, `AppleOption::ServiceType` and the
  `notsent_lowat` options.
- Linux: `usb::UsbBulk` claims an interface of a USB device and runs bulk transfers.
- Linux: `SetOption` takes options of VSOCK, netlink, TIPC, packet, raw CAN, ISO-TP, J1939,
  IEEE 802.15.4 and Bluetooth sockets.
- Redox: `SendMsg` and `RecvMsg` on IPv4 UDP sockets, which `quic::Endpoint` uses, and
  registration of UDP sockets.
- Linux: `quic::RdmaLink` carries QUIC packets over an `RdmaConnection`.
- `SyscallOp::socket` takes a socket family and type from `net::family`. A pair that the
  system does not have does not compile.
- A graph can create a socket and connect it (`OpBuilder::create_socket`,
  `connect_created`) or create a pipe (`create_pipe`, `read_piped`, `write_piped`) for its
  other nodes. Several nodes can use one descriptor that the graph owns.
- Linux: `RdmaDatagramSocket` sends and receives unreliable RDMA datagrams.
- `RdmaEndpoint::share` gives a peer access to a range of memory, which it uses with
  `RdmaMessage::write_remote` and `read_remote`.
- `Engine::scoped_offload` runs a caller's blocking closures on the engine's own
  workers behind `Quirks::OFFLOAD_MAY_BLOCK`, or on rayon's global threads after
  `ProcessControlBlock::with_rayon_offload`.
- `Engine::offload` runs one such closure as an operation with a completion, and its
  ticket gives the typed result. `Engine::scope_with` lets it borrow data from outside
  the engine. `task::Driver::offload` returns it as a future.
- `Config::with_elastic_workers` lets an engine add own workers under load and end
  them when idle.
- Terminal devices and Windows communication ports: `SerialDrain` waits on the pool until
  every written byte is sent, behind `Quirks::POOL_MAY_WAIT`.
- `SerialWait` waits for line events: every kind on Windows communication ports, and
  changes of the modem lines on Linux behind `Quirks::POOL_MAY_WAIT`.
- Linux: `XdpSocket::open_shared` opens sockets of several interfaces over one frame
  memory, and `XdpReceived::forward` passes a frame between them without a copy.
- Linux: `XdpParts::Many` sends and receives `AF_XDP` frames of several parts, and
  `PacketReceiveRing::join_fanout` shares an interface's frames between rings.
- Linux: `XdpSocket::open_stamped` runs a caller's program that stamps received frames,
  and `XdpReceived::timestamp` returns the stamp. The separate GPL crate
  `charon-xdp-timestamps` holds a program that asks the interface.
- Event ports, `/dev/poll` and `poll` run `SendHandles` and `RecvHandles`.
- `SetOption` takes the socket options of one system, in variants that exist only
  there.
- `ChildCommand::cgroup` starts a child in a Linux control group and
  `ChildCommand::job` in a Windows job object.
- Windows 11 and Windows Server 2022: IOCP runs `PollReady` on registered
  sockets.
- `Reservation<KernelOnly>::with_read_only_files` maps files opened for reading,
  and `Reservation::lend` lends mapped granules to a device.
- `PollReady` waits until a descriptor is readable, writable or has priority
  data, on every Unix primary. The pool runs it behind `Quirks::POOL_MAY_WAIT`.
- Linux: `FenceWait` waits for the GPU work behind a `sync_file` and fails with
  `ErrorKind::FenceFailed` if the work did. The pool runs it behind
  `Quirks::POOL_MAY_WAIT`.
- Windows: `Backend::WinApc` runs `Read`, `Write`, `ReadDirect` and `WriteDirect`
  on overlapped handles no completion port holds, behind
  `Quirks::ALERTABLE_WAITS`.
- `Backend::SolarisDevPoll` is a primary on illumos and Solaris.
- Redox: event queues run `Readv`, `Writev`, `RecvMultishot` and
  `ReadMultishot`; the pool runs
  `Statx`, `Readv` and `Writev`, and `VmCommit` and `VmDecommit` behind their
  opt-ins.
- illumos: the pool runs `SetXattr` and `FSetXattr`, and event ports run
  `WatchVnode` behind `Quirks::WATCH_MISSES_TRUNCATION`.
- Windows: the pool runs `SymlinkAt` for relative targets.
- Redox: the event-scheme primary runs `Accept` and `AcceptMultishot`.
- `Backend::PosixPoll` is a primary on Linux, Apple systems, the BSDs and illumos.
- `FutexWake`, and `FutexWait` on the pool behind `Quirks::POOL_MAY_WAIT`, on
  every system.
- Windows: `Inline` runs `LockFile` that fails at once and `SerialControl` on
  communication ports; the pool runs `LinkAt`, `Socket`, `Shutdown`,
  `FileAdvise` (`WillNeed`), `SyncFileRange` and extended attributes.
- Linux: epoll runs `Splice` and `Tee` between pipes and non-blocking sockets;
  the pool runs `Splice` and `Tee` behind `Quirks::POOL_MAY_WAIT`.
- `buf::MemfdRange` owns a shrink-sealed anonymous file on Linux and
  FreeBSD, or adopts a checked descriptor range without granting CPU access.
- Linux `buf::DmaBuf` allocates system and CMA heap buffers or exports memfd
  ranges through udmabuf. DMA-BUF mapping uses a synchronization bracket and
  requires a T2 vouch for direct CPU access.
- Buffer placement and pin-policy queries, Linux `SecretMemory`, 1 GiB
  hugetlb slabs, transparent huge-page advice, Windows large-page allocations
  and Linux/Windows NUMA slab placement.
- FreeBSD large-page files and slabs, Intel macOS superpages, Linux DAX
  reservations, Windows sections and AWE memory, Windows nonpageable slabs,
  and macOS IOSurface, Mach memory entries and Metal storage.
- Linux IOMMUFD address registrations, FreeBSD netmap extra-buffer pools,
  System V memory including illumos ISM/DISM, and generic external device
  and host-memory ownership.

- `MemAdvise` opt-ins: `Quirks::MEM_ADVISE_ROUNDS_OUT` rounds a buffer that
  is not whole pages out to the pages it touches for advice that keeps the
  bytes; `op::AdviseVouch` (an `unsafe` word, a new `vouch` field on
  `SyscallOp::MemAdvise`) does so for `DontNeed` and admits it on a pinned
  slab; Windows `DontNeed` through `DiscardVirtualMemory`
  (`Quirks::WINDOWS_DISCARD_MAY_KEEP_BYTES`) and `PopulateRead` and
  `PopulateWrite` through `PrefetchVirtualMemory`
  (`Quirks::WINDOWS_POPULATE_MAY_FAULT_LATER`).

- The Windows blocking pool resolves names behind `Quirks::DNS_MAY_BLOCK`
  and, behind `Quirks::POOL_MAY_WAIT`, runs `Recv`, `Send`, `Accept`,
  `Connect`, `SendMsg`, `RecvMsg` and handle frames on registered sockets no
  completion port holds; zero-copy sends copy there with
  `Quirks::COPY_ZERO_COPY_SEND`, and a handle receive keeps its ownership
  vouch.

- Explicit `Quirks` gates for oversized io_uring rings, copying sends,
  bounded positional cross-filesystem copies and peer-dependent work on
  engine-local blocking workers. Defaults retain the strict contracts.

- Linux `vm::sparse::CpuMemory`: sparse CPU-backed granules with a private
  memfd and explicit host/device visibility transitions, staging,
  pre-execution cancellation and poisoned-span exclusion.

- Windows `MemMap` and `MemUnmap` on the blocking pool (Windows 10 1803
  and later): reservations are placeholders, a view of the file replaces
  the granules' placeholder, and unmapping restores it. Into a
  `KernelOnly` reservation, or a `ReadWrite` one on the caller's word
  (`vm::Vouch`). Every failure leaves the granules reserved; an unmap
  whose range cuts a view is `InvalidInput` with no effect.
- Vouched CPU-visible views on kqueue systems and illumos (with
  `Quirks::MAP_MAY_LOSE_GRANULES`): `MemMap` into a `ReadWrite`
  reservation wires every page with `mlock(2)` until unmap, and a refused
  wiring reserves the granules again and fails with `LimitReached`.

- Linux UDP transmit time: `SyscallOp::SendMsg`, `SendMsgZeroCopy` and
  `NetOp::SendDatagram` take `transmit_time: Option<Duration>` (an
  `SCM_TXTIME` record; refused with `Unsupported` elsewhere).
- Per-datagram receive values: `ReceivedMessage::timestamp`,
  `hop_limit` and `traffic_class` report the software receive time, the
  IPv4 TTL or IPv6 hop limit and the TOS byte or traffic class of a socket
  created with `SocketFlags::RX_TIMESTAMP` (Linux and the BSDs),
  `RECV_HOP_LIMIT` or `RECV_TRAFFIC_CLASS`. Every UDP receive now supplies
  the control buffer, whatever `ReceiveControl` says.
- Linux software transmit timestamps: `LinuxFlags::TX_TIMESTAMP` queues
  one report per send on the socket's error queue, and
  `ReceiveControl::TransmitTimestamps` reads it into
  `ReceivedMessage::transmit` (`TransmitReport`: send counter and
  `TransmitStage`) and `timestamp`.
- `SyscallOp::SendHandles` takes a `transfer: HandleTransfer`: `Copy`
  returns the originals on every outcome; `MoveOnSuccess` closes them
  after a completed send.
- Fallible allocation throughout: engine, driver and task state is
  reserved with `try_reserve_exact`, so a refused allocation returns
  `ErrorKind::OutOfMemory` instead of aborting. `MetadataBuf`, `AddrBuf`,
  `HandleBuf` and `task::Driver` are created with `try_new`;
  `op::boxed_handles` boxes a Windows `SendHandles` list;
  `PbufError::OutOfMemory` reports a refused ring book.
- The engine: a completion-based syscall router with typestated buffers,
  one completion per accepted operation, cancellation, staged and linked
  submission, registered descriptors, and a `Future` layer.
- Drivers: io_uring and epoll on Linux, kqueue on macOS, FreeBSD, NetBSD,
  OpenBSD and DragonFly, I/O completion ports on Windows, a blocking pool of
  scoped threads, and `Inline` for proven never-blocking devices. Each runs
  its suite natively (docs/native-runs.md). illumos and
  Solaris use event ports or `/dev/poll`, and Redox its event scheme.
- Kernel AIO secondaries for registered files: `LinuxLibaio` for `O_DIRECT`
  files, `BsdKernelAio` on FreeBSD (`SIGEV_KEVENT`) and on NetBSD through a
  signal claimed with `ProcessControlBlock::claim_aio_signal`, and
  `DarwinPosixAio` on macOS 26 and later.
- Operations for files, sockets, memory (slabs, reservations, mappings),
  signals, timers, name lookups and `Transfer` between endpoints; the
  per-backend coverage is in docs/coverage.md.
- Unix-domain stream and datagram sockets (`SocketDomain::Unix`) with
  `net::SocketAddress` and `net::UnixAddress` (paths, and abstract names
  on Linux and Android) for `Bind` and `Connect`; `ResolveDns` takes the
  IP-only `IpFamily`. A connect to a path needs
  `Quirks::UNIX_PATH_CONNECT_MAY_BLOCK` (Q12).
- Operation graphs: `OpGraph` holds up to 64 operations with
  dependencies, and `Engine::submit_graph` runs them on every primary.
  Each operation starts once its predecessors succeeded. A failed,
  cancelled, short or timed-out operation cancels the operations that
  wait on it, which then complete without effect. `OpBuilder` also
  supports graph-owned intermediate buffer handoff stages (`read_seekable`,
  `recv_sequential`, `recv_sequential_after_stream`, `write_seekable`,
  `send_sequential`, `send_sequential_after_stream`) backed by
  preallocated `Config::handoff_buffers` (`Done::Handoff`), released when
  the producer and all downstream consumers end. `Engine::submit_graph`
  now runs `Shape::plan` (`Engine::plan_caps()`) to fuse eligible
  seekable handoffs into zero-buffer `CopyFileRange` and pipe-involving
  handoffs into zero-buffer `Splice`, and automatically lowers eligible
  linear chains to `io_uring` `IOSQE_IO_LINK` chains (`Inline` priority
  preserved).
- Graph-owned descriptors: `OpBuilder::open_seekable_for` opens a file
  with any access and disposition for `OpBuilder::write_opened`, and
  `OpBuilder::accept_sequential` hands an accepted socket to
  `recv_accepted` or `send_accepted`; the graph closes it after the
  consumer's terminal event. Windows refuses accept handoffs before any
  effect.
- Two-step `Transfer` bounce copies for descriptor-to-descriptor pairs
  without a direct kernel route (`Config::handoff_buffers` ×
  `Config::handoff_buffer_size`), tracking sequential-source losses in
  `CancelEffect::PartialLoss` and `FailureEffect::PartialLoss`
  (`TerminalOutcome::lost()`).
- Direct I/O (`OpenSetup`, `DirectAlign`, `ReadDirect`, `WriteDirect`,
  `ReadvDirect`, `WritevDirect`): OS direct-open flags (`O_DIRECT`,
  `F_NOCACHE`, `FILE_FLAG_NO_BUFFERING`), registration alignment probes
  (`Engine::direct_align`), strict cached/direct mutual exclusion, and
  `io_uring` fixed-slab lowering.
  OpenBSD, illumos and Solaris refuse `CacheMode::Direct`.
- Vectored I/O (`Readv`, `Writev`, `ReadvDirect`, `WritevDirect`),
  multi-slab buffer-set registration (`Includes`, `Engine::register_slab`
  over `SlabSlice` buffer sets), internal `io_uring` fixed-buffer lowering,
  and automatic `OpGraph` linear chain merging for contiguous `Read`/`Write`/
  `ReadDirect`/`WriteDirect` runs with proven byte-conserving outcome
  splitting.
- Multishot streams (`AcceptMultishot`, `RecvMultishot`, `StreamTicket`,
  `StreamEvent`, `StreamBuf`, `KernelPbufRing`, `StreamBufPool`,
  `stream_cq_headroom`), `AcceptSetup` applied to single-shot `Accept`
  and `submit_accept_stream`, and transparent single-shot fallback
  re-arming on readiness backends and `EINVAL`.
- Typed setup for files and sockets charon opens, creates, or accepts
  (`OpenSetup`, `SocketSetup`, `AcceptSetup`), and the
  operating-system quirks as opt-ins (`Quirks`, docs/quirks.md).
- `SyscallOp::RawFcntl` (opt-in tier T2): an `fcntl(2)` command from
  charon's per-system table on a registered or borrowed descriptor,
  `FcntlCall` checked at submit; commands that change engine state are
  refused. Commands that can wait run on the pool only with
  `Quirks::RAW_CONTROL_MAY_BLOCK` (Q11).
- `charon::hazmat` behind `--cfg charon_hazmat` (opt-in tier T3,
  unverified): `unchecked_fcntl` for commands outside the table and
  `ioctl` for `SyscallOp::RawIoctl`, both on the pool only, with Q11;
  `uring_cmd` for `SyscallOp::RawUringCmd` (`IORING_OP_URING_CMD`,
  io_uring only), whose buffer the engine holds until the terminal
  completion.
- `SendMsg` and `RecvMsg` on illumos event ports, and accept, receive and
  read streams over the one-shot kinds.
- On illumos, `Statx`, `MemAdvise(WillNeed)`, `GetXattr` and `FGetXattr`, and
  behind their opt-ins `VmDecommit`, `MemMap` and `MemUnmap`, all on the
  blocking pool.
- Extended attributes on FreeBSD and NetBSD, and `SyncFileRange` on NetBSD,
  all on the blocking pool.
- `FileAdvise(WillNeed)` on the blocking pool of Apple systems, through
  `F_RDADVISE`.
- Kani proofs of the bookkeeping, Miri for code without
  system calls, and loom models of the console signal state.
- Style: allow and adopt stable `if let` match guards (`Rust >= 1.95`)
  across `AGENTS.md`, `docs/rust-guidelines.md`, and `src/`.

- `task::net::UnixDatagram` for connected Unix-domain datagram sockets. Its `receive_from` tells the
  sender and whether the datagram was cut. Windows: the functions of `task::fs` that take a path,
  `UnixListener`, `UnixStream` and `task::process::pipe`. illumos and Solaris: `WaitChild` and
  `SetOption`.

### Changed

- `graph::PlanCaps` is a set of bit flags instead of seven `bool` fields.
- Vectored operations and messages take and return `buf::IoBufs` instead of a `heapless::Vec`. Make
  one from a buffer with `IoBufs::from`, or from several with `IoBufs::try_from_iter`. Without
  crypto features a `SyscallOp` takes 136 bytes instead of 736 on 64-bit Unix systems.
- `OpGraph::into_ops` returns a `Vec`, and adding a node to a graph can fail with `OutOfMemory`. With
  io_uring on Linux a graph of two writes to `/dev/null` takes 3.9 µs instead of 13.1.
- epoll, kqueue, event ports, `/dev/poll` and `poll` try an operation on a registered socket before
  they wait. epoll and kqueue keep watching the socket, so later operations register nothing. A lone
  loopback round trip takes 8.5 µs instead of 14.5 with epoll, and 14.4 instead of 21.8 on macOS.
- `SendMsg` and `RecvMsg` on a registered socket no longer ask the system what the socket is. With
  io_uring on Linux a loopback datagram takes 4.7 µs instead of 7.4.

### Fixed

- Options with millisecond or microsecond resolution, such as `TCP_USER_TIMEOUT` and
  `SO_BUSY_POLL`, round fractions up above one unit as documented, not down.
- Windows: a receive on a Unix-domain stream no longer hangs when the peer's close
  races its start.
- Windows: a receive on a Unix-domain socket no longer waits forever when the
  peer closes as it starts, on IOCP and on the pool.
- Linux: `FutexWake` with `max_waiters` 0 no longer wakes a waiter.
