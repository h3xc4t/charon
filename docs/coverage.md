# Coverage

What charon does with each operation on each backend, with no opt-in and
with the worst opt-in the cell offers, and how charon's operations measure
against each system's full interface. The policy is `AGENTS.md` §18; the
opt-ins are listed one by one in `docs/quirks.md`, "Opt-ins". Per-OS
availability of socket families (`AF_*`) and socket types (`SOCK_*`) for
these operations is catalogued in [socket families](sockets.md).
The matrix comes from `src/coverage.rs`. Inventory tests pin the io_uring,
IoRing, RIO and kqueue tables to the corresponding Rust bindings and
check the rendered rows. The Windows overlapped-call catalogue groups
interfaces by subsystem and records their exposure separately.

## Reading a cell

The first mark is the route without an opt-in:

| Mark | Meaning |
|---|---|
| `N` | Native: a driver runs it and keeps the whole contract, for the targets it accepts (it may decline others to the next backend) |
| `P` | Planned: the backend has a mechanism; charon has not built it. Submitting it there is `Unsupported` |
| `R` | Refused: the backend has a mechanism, but every route through it gives up a promise, so only the opt-in that follows opens it (the pool and sockets, a copying send in place of a zero-copy one) |
| `–` | Absent: the backend has no mechanism for it, with or without an opt-in |

An opt-in tier may follow: `T1` to `T4`, the worst tier among the cell's
opt-ins, with `?` while that opt-in is planned rather than built. A
refused cell always has one, an absent cell never. For example, `R T1` on
`Recv` for the pools requires the built T1 waiting opt-in, and `R T1?` would
mark a refused route whose T1 opt-in is planned.

Each column is the backend as built for the system named. Native tests exercise
Linux, macOS, Windows, FreeBSD, NetBSD, OpenBSD, DragonFly, illumos and Redox
([native runs](native-runs.md)). CI cross-checks FreeBSD and Windows. `CpuBound` is the same on
every system and exists only with the `rayon` feature; without it the
pool takes its copies. `Engine::supports` answers from
the same table (io_uring also asks its probe, so an old kernel shows less).

Darwin kqueue supplies `Send` and `SendMsg` when the build targets macOS 11 or later.
`RecvMsg` is available on macOS, including older supported deployments.
FreeBSD supplies both datagram message routes. Other BSD and Apple
targets decline them. `SendSegmentation::Offload` is a per-send request
on these routes, not a separate route: Linux and Windows probe the socket
before sending, FreeBSD and macOS refuse it
([quirks](quirks.md#socket-families-and-privileges)). The BSD pool's `Fallocate`
opt-in applies only on FreeBSD and only to `Reserve`; `Engine::supports`
requires `Quirks::RESERVE_MAY_ALLOCATE_AT_SIZE_LIMIT` there. Filesystem
support is determined by the operation's completion. `MemMap` maps
read-only into a reservation made with `with_read_only_files`, on every route
that maps files ([views](quirks.md#files-mapped-into-a-reservation)). `WatchVnode` runs on
every kqueue system. In the BSD pool, `CopyFileRange` and `FileAdvise` run on
FreeBSD, extended attributes on FreeBSD and NetBSD, and `SyncFileRange` on
NetBSD; the other BSDs return `Unsupported`. The illumos/Solaris column is verified on illumos only. `PollReady` on
IOCP takes registered sockets and needs Windows 11 or Windows Server 2022
(`Engine::supports`). `FenceWait` exists only
on Linux, which has `sync_file`
([readiness and fences](quirks.md#readiness-and-fences)). On illumos
`Fallocate` has no route ([hole punching](quirks.md#hole-punching-on-illumos)).

The [buffer backing catalogue](buffer-allocation.md#backings) records
platform allocation, ownership and registration support independently of
the active completion backend.

The `Connect` T1 on io_uring, epoll, kqueue and IOCP is Q12 and covers only a
Unix-domain path; IP addresses and abstract names connect without it.
The `RecvHandles` T1 on macOS kqueue is Q13, which marks received
descriptors close-on-exec after `recvmsg`. It also covers `poll` on Apple systems and
every primary on Solaris. A current illumos kernel delivers them close-on-exec
and needs no flag, although it shares the Solaris column. On macOS `quic::recv_unix`
also requires Q13 and closes unexpected rights. Pool descriptor receipt on
Darwin requires both Q13 and `POOL_MAY_WAIT`. The waiting gate supplies
Unix peer operations and portable timers, and sequential transfers on
Unix peer descriptors and synchronous Windows pipes. On Linux it also
supplies the pool's `Splice`, `Tee` and `FutexWait`. Epoll runs `Splice` and
`Tee` between pipes, and between a pipe and a non-blocking socket; it
declines a regular file, whose side of a splice can wait for its disk.
Transfers and fused graph pairs lower to `Splice` on io_uring only. On Windows it
also supplies the transfers, accepts and connects of Winsock sockets that no
completion port holds. Copying sends require `COPY_ZERO_COPY_SEND`
and retain native priority; a copying pool send also requires
`POOL_MAY_WAIT`.

Opt-ins that are not tied to one operation (a ring larger than the kernel
allows, clamped) are in `docs/quirks.md` only.

The io_uring `Bind` and `Listen` need Linux 6.11 and `Pipe` needs 6.16;
each opcode is probed. `Inline` comes first and takes the same sockets and
every pipe, so io_uring runs them only where `Inline` is off. The io_uring
`Bind` takes IP addresses. A Unix-domain path, netlink, packet or CAN address
binds on the pool.

Bluetooth sockets use the existing socket-operation routes. Unix creation
requests RFCOMM streams or L2CAP sequenced packets from the kernel; bind and
listen are bounded inline calls, while connect uses the selected primary.
Windows currently creates RFCOMM streams only. IOCP probes `ConnectEx` and
`AcceptEx` independently before admitting those operations; Windows L2CAP
and Bluetooth datagram sockets are absent. Cross-target compilation does
not verify radio availability or peer behavior; see the native checklist.

macOS `AF_SYSTEM` and `AF_NDRV`, Linux `AF_TIPC` and `AF_IEEE802154`
support unfused creation. Typed bind and connect inputs cover TIPC,
radio, kernel control and NDRV addresses as applicable. TIPC sockets report their names. macOS also provides
event filters, record decoding, control lookup and Ethernet II attachment. `AF_ALG` remains unavailable. See the [family contracts](sockets.md#remaining-system-socket-families)
for native availability, individual implementation boundaries and privilege constraints.

The optional [QUIC adapter](quic.md) shares AES-GCM, HKDF-SHA256 and
HMAC-SHA256 endpoint primitives through `crypto`. The rustls AWS-LC provider supplies TLS and QUIC packet keys.
Per-descriptor TCP kTLS capability is independent.
[IP carriers](quic.md#ip-carriers) support UDP, framed TCP and complete
raw IP envelope decoding on all QUIC targets. Native SCTP record I/O
and raw IPv4 socket setup are Linux-only and probed at use.
[Message queue carriers](quic.md#message-queues) make their own system calls,
not engine operations: POSIX queues on Linux and FreeBSD, System V queues on
Linux, FreeBSD and macOS, Mach ports on macOS and mailslots on Windows.

## Mechanisms without a backend

These system mechanisms can move data or wait, but none is a
[`Backend`](../src/backend.rs): each lacks something the engine contract needs,
and a shipped backend covers the same operations on the same system.

| Mechanism | What it lacks | Used instead |
|---|---|---|
| glibc and musl POSIX AIO | It runs on a worker pool with process-wide lifetime, which an engine can neither bound nor join (P4, P8). A signal, signalfd or `SIGEV_THREAD` notification changes only how completion is delivered. | io_uring, native AIO, the pool |
| Signal-driven I/O (`SIGIO`) | `O_ASYNC` and the signal's owner belong to the open file description, so arming one operation changes every alias of the caller's descriptor. A full signal queue loses events, and recovery needs another poller. | epoll, kqueue, event ports, `poll(2)` |
| Grand Central Dispatch I/O (`dispatch_io`) | A read returns memory the system allocates, not the caller's buffer, so every read adds a copy and an allocation without a bound. Closing a channel stops all its operations, and none can be canceled alone. | kernel AIO on kqueue, the pool |
| Windows event waits (`WaitForMultipleObjects`) | One wait takes 64 handles, fewer than an engine's capacity, and more need further threads. The same overlapped calls complete through the port without that limit. | IOCP, alertable I/O |
| `select(2)` | A set holds only descriptors below `FD_SETSIZE`, so any other would have to be refused. | `poll(2)` |

A secondary registers its wakeup with the primary when the
platform supports it. The engine drains the secondary's completion queue
under the [secondary wakeup protocol](architecture.md#engine-and-routing).

### `poll(2)`

`PosixPoll` is a primary on Linux, Apple systems, the BSDs and illumos. It is
used where the system's own primary is not allowed by `Config::with_backends` or,
on Linux, does not work in the process. It runs what the event ports column of the
matrix shows as `N`. It differs from the other primaries in this:

- The kernel keeps no registration, so each wait passes every waiting descriptor
  and costs time in proportion to the engine's capacity.
- `poll` does not say how many bytes are ready. A plain read or write therefore
  needs a non-blocking descriptor, as on event ports, and a blocking one is
  declined. Socket calls, accepts and connects take either.
- A descriptor the system cannot poll (`POLLNVAL`) is declined.
- Timers end at the next millisecond.
- Signal, process, file and handle operations have no route on it.
- An executor cannot wait on it: no one descriptor stands for all it waits on, so
  `task::Driver::readiness` returns `Unsupported`. `turn` works.

The shared engine tests run on it beside each system's own primary.

### `/dev/poll`

`SolarisDevPoll` is a primary on illumos and Solaris, used where
`Config::with_backends` does not allow event ports. It comes before `PosixPoll`
and shares its driver, its operations and the limits above but one: the kernel
keeps the set of waiting descriptors, so a wait costs time in proportion to those
that are ready. The set knows an entry by descriptor number, so an operation waits
on its own duplicate, or on the engine's descriptor if no other operation does.
The entry leaves the set before the duplicate closes. A forked child
cannot use the set (`EACCES`).

### Alertable I/O

`WinApc` is a secondary beside IOCP. It runs `Read`, `Write`, `ReadDirect` and
`WriteDirect` with `ReadFileEx` and `WriteFileEx` on overlapped handles that no
completion port holds: unregistered ones, and files registered for IoRing that
IoRing did not take. IOCP declines those. Synchronous handles, sockets, handles
the application bound to its own port, and disk transfers without an offset are
declined. Scatter and gather calls and socket operations have no route: the first
take no completion routine, and a socket must be registered, which binds it to the
port.

It starts only behind `Quirks::ALERTABLE_WAITS`
([Q16](quirks.md#q16-alertable-waits)). While a readiness adapter is registered
it takes nothing, since the adapter's helper thread cannot run this thread's
routines, and registering an adapter with a transfer in flight is `Busy`.

## Executor readiness

| Active backend | What wakes the readiness waiter |
|---|---|
| io_uring | Ring descriptor readable after CQ activity, including the engine's armed wake request |
| epoll | Epoll descriptor readable, or the next userspace timer deadline |
| Apple or BSD kqueue | Kqueue descriptor readable, including native timers and the wake filter. The Apple signal recheck follows [Q2](quirks.md#q2-signal-waits-on-apple-systems). |
| Windows IOCP | One completion-port dequeue, or the next userspace timer deadline |
| `poll` | None: `readiness` is `Unsupported` |
| Pool-only or inline-only | Engine wake channel for worker results and remote messages |

Pool and Rayon results notify the active primary after publication. Inline
results are drained on the engine thread. This wait interface leaves each
operation's admission and routing as shown in the matrix.

## Matrix

<!-- matrix:begin -->
| Operation | Inline (Unix) | Inline (Windows) | io_uring | epoll | CpuBound (all) | pool (Linux) | kqueue (Apple) | kqueue (BSD) | pool (Apple) | pool (BSD) | event ports | pool (illumos/Solaris) | Inline (Redox) | event (Redox) | pool (Redox) | IOCP | pool (Windows) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `Read` | N | N | N | N | – | N T1 | N | N | N T1 | N T1 | N | N T1 | N | N | N T1 | N | N T1 |
| `Write` | N | N | N | N | – | N T1 | N | N | N T1 | N T1 | N | N T1 | N | N | N T1 | N | N T1 |
| `Readv` | – | – | N | N | – | N T1 | N | N | N T1 | N T1 | N | N T1 | – | N | N | – | N T1 |
| `Writev` | – | – | N | N | – | N T1 | N | N | N T1 | N T1 | N | N T1 | – | N | N | – | N T1 |
| `ReadDirect` | – | – | N | – | – | N | – | – | N | N | – | N | – | – | – | N | N |
| `WriteDirect` | – | – | N | – | – | N | – | – | N | N | – | N | – | – | – | N | N |
| `ReadvDirect` | – | – | N | – | – | N | – | – | N | N | – | N | – | – | – | N | N |
| `WritevDirect` | – | – | N | – | – | N | – | – | N | N | – | N | – | – | – | N | N |
| `FsSync` | – | – | N | – | – | N | – | – | N | N | – | N | – | – | N | – | N |
| `Fallocate` | – | – | N | – | – | N | – | – | N | R T1 | – | – | – | – | – | – | N |
| `OpenAt` | – | – | N | – | – | N | – | – | N | N T1 | – | N | – | – | N | – | N |
| `Close` | – | – | N | – | – | N | – | – | N | N | – | N | – | – | N | – | N |
| `Statx` | – | – | N | – | – | N | – | – | N | N | – | N | – | – | N | – | N |
| `UnlinkAt` | – | – | N | – | – | N | – | – | N | N | – | N | – | – | N | – | N |
| `RenameAt` | – | – | N | – | – | N | – | – | N | N | – | N | – | – | N | – | N |
| `MkdirAt` | – | – | N | – | – | N | – | – | N | N | – | N | – | – | N | – | N |
| `Truncate` | – | – | N | – | – | N | – | – | N | N | – | N | – | – | N | – | N |
| `SymlinkAt` | – | – | N | – | – | N | – | – | N | N | – | N | – | – | N | – | N |
| `LinkAt` | – | – | N | – | – | N | – | – | N | N | – | N | – | – | N | – | N |
| `FileAdvise` | – | – | N | – | – | N | – | – | N | N | – | – | – | – | – | – | N |
| `SyncFileRange` | – | – | N | – | – | N | – | – | – | N | – | – | – | – | – | – | N |
| `GetXattr` | – | – | N | – | – | N | – | – | N | N | – | N | – | – | – | – | N |
| `SetXattr` | – | – | N | – | – | N | – | – | N | N | – | N | – | – | – | – | N |
| `FGetXattr` | – | – | N | – | – | N | – | – | N | N | – | N | – | – | – | – | N |
| `FSetXattr` | – | – | N | – | – | N | – | – | N | N | – | N | – | – | – | – | N |
| `LockFile` | N | N | – | – | – | R T1 | – | – | R T1 | R T1 | – | R T1 | – | – | R T1 | N | – |
| `UnlockFile` | N | N | – | – | – | – | – | – | – | – | – | – | – | – | – | N | – |
| `SerialControl` | N | N | – | – | – | – | – | – | – | – | – | – | N | – | – | – | – |
| `I2cControl` | N | – | – | – | – | N | – | – | – | – | – | – | – | – | – | – | – |
| `WatchVnode` | – | – | N | N | – | – | N | N | – | – | R T1 | – | – | – | – | N | – |
| `PollReady` | – | – | N | N | – | R T1 | N | N | R T1 | R T1 | N | – | – | N | – | N | – |
| `FenceWait` | – | – | N | N | – | R T1 | – | – | – | – | – | – | – | – | – | – | – |
| `SerialDrain` | – | – | – | – | – | R T1 | – | – | R T1 | R T1 | – | R T1 | – | – | – | – | R T1 |
| `SerialWait` | – | – | – | – | – | R T1 | – | – | – | – | – | – | – | – | – | N | – |
| `Socket` | N | N | N | – | – | N | – | – | N | N | – | N | N | – | N | – | N |
| `Accept` | – | – | N | N | – | R T1 | N | N | R T1 | R T1 | N | – | – | N | – | N | R T1 |
| `AcceptMultishot` | – | – | N | N | – | – | N | N | – | – | N | – | – | N | – | N | – |
| `Connect` | – | – | N T1 | N T1 | – | R T1 | N T1 | N T1 | R T1 | R T1 | N T1 | – | – | – | – | N T1 | R T1 |
| `Bind` | N | N | N | – | – | N | – | – | N | N | – | N | N | – | N | – | N |
| `Listen` | N | N | N | – | – | – | – | – | – | – | – | – | N | – | – | – | – |
| `Send` | – | – | N | N | – | R T1 | N | N | R T1 | R T1 | N | – | – | N | – | N | R T1 |
| `SendMsg` | – | – | N | N | – | R T1 | N | N | R T1 | R T1 | N | – | – | N | – | N | R T1 |
| `Recv` | – | – | N | N | – | R T1 | N | N | R T1 | R T1 | N | – | – | N | – | N | R T1 |
| `RecvMsg` | – | – | N | N | – | R T1 | N | N | R T1 | R T1 | N | – | – | N | – | N | R T1 |
| `RecvMultishot` | – | – | N | N | – | – | N | N | – | – | N | – | – | N | – | N | – |
| `ReadMultishot` | – | – | N | N | – | – | N | N | – | – | N | – | – | N | – | N | – |
| `SendZeroCopy` | – | – | N T1 | R T1 | – | R T1 | R T1 | R T1 | R T1 | R T1 | – | – | – | – | – | R T1 | R T1 |
| `SendMsgZeroCopy` | – | – | N T1 | R T1 | – | R T1 | R T1 | R T1 | R T1 | R T1 | – | – | – | – | – | R T1 | R T1 |
| `SendHandles` | – | – | N | N | – | R T1 | N | N | R T1 | R T1 | N | – | – | – | – | N T1 | R T1 |
| `RecvHandles` | – | – | N | N | – | R T1 | R T1 | N | R T1 | R T1 | R T1 | – | – | – | – | N T2 | R T2 |
| `RecvZeroCopy` | – | – | P | – | – | – | – | – | – | – | – | – | – | – | – | – | – |
| `Shutdown` | – | – | N | – | – | N | – | – | N | N | – | N | – | – | N | N | N |
| `PipeConnect` | – | – | – | – | – | – | – | – | – | – | – | – | – | – | – | N | – |
| `PipeDisconnect` | – | N | – | – | – | – | – | – | – | – | – | – | – | – | – | N | – |
| `Splice` | – | – | N | N | – | R T1 | – | – | – | – | – | – | – | – | – | – | – |
| `Tee` | – | – | N | N | – | R T1 | – | – | – | – | – | – | – | – | – | – | – |
| `CopyFileRange` | – | – | – | – | – | N T1 | – | – | – | N | – | – | – | – | – | – | – |
| `MemCopy` | N | N | – | – | N | N | – | – | N | N | – | N | N | – | N | – | N |
| `Transfer` | N | N | N | N | N | N T1 | N | N | N T1 | N T1 | N | N T1 | N | N | N T1 | N | N T1 |
| `MemAdvise` | – | – | N T2 | – | – | N T2 | – | – | N T1 | N T1 | – | N T1 | – | – | – | – | N T2 |
| `VmCommit` | – | – | – | – | – | N T1 | – | – | R T1 | R T1 | – | R T1 | – | – | R T1 | – | N |
| `VmDecommit` | – | – | – | – | – | N | – | – | R T1 | R T1 | – | R T1 | – | – | R T1 | – | N |
| `MemMap` | – | – | – | – | – | N T2 | – | – | R T2 | R T2 | – | R T2 | – | – | R T2? | – | N T2 |
| `MemUnmap` | – | – | – | – | – | N | – | – | R T1 | R T1 | – | R T1 | – | – | – | – | N |
| `Timeout` | N | N | N | N | – | R T1 | N | N | R T1 | R T1 | N | R T1 | N | N | R T1 | N | R T1 |
| `LinkTimeout` | – | – | N | – | – | – | – | – | – | – | – | – | – | – | – | – | – |
| `SignalWait` | – | – | N | N | – | – | R T1 | N | – | – | – | – | – | – | – | N T1 | – |
| `Pipe` | N | N | N | – | – | N | – | – | N | N | – | N | N | – | N | – | N |
| `WaitChild` | – | – | N | N | – | – | N | N | – | – | N | – | – | – | – | N | – |
| `Spawn` | – | – | – | – | – | N | – | – | N | N | – | N | – | – | – | – | N |
| `FutexWait` | – | – | N | – | – | R T1 | – | – | R T1 | R T1 | – | R T1 | – | – | R T1 | – | R T1 |
| `FutexWake` | N | N | N | – | – | N | – | – | N | N | – | N | N | – | N | – | N |
| `ResolveDns` | – | – | – | – | – | R T1 | – | – | R T1 | R T1 | – | R T1 | – | – | R T1 | N | R T1 |
| `RawFcntl` | N T2 | – | – | – | – | N T3 | – | – | N T3 | N T3 | – | N T3 | N T2 | – | N T3 | – | – |
| `RawIoctl` | – | – | – | – | – | R T3 | – | – | R T3 | R T3 | – | R T3 | – | – | R T3 | R T3 | – |
| `RawUringCmd` | – | – | N T3 | – | – | – | – | – | – | – | – | – | – | – | – | – | – |
| `SetOption` | N | N | – | – | – | – | – | – | – | – | – | – | – | – | – | – | – |
| `AeadEncrypt` | N | N | – | – | N | N | – | – | N | N | – | N | N | – | N | – | N |
| `AeadDecrypt` | N | N | – | – | N | N | – | – | N | N | – | N | N | – | N | – | N |
| `Hash` | N | N | – | – | N | N | – | – | N | N | – | N | N | – | N | – | N |
| `Compress` | N | N | – | – | N | N | – | – | N | N | – | N | N | – | N | – | N |
| `Decompress` | N | N | – | – | N | N | – | – | N | N | – | N | N | – | N | – | N |
| `Checksum` | N | N | – | – | N | N | – | – | N | N | – | N | N | – | N | – | N |
| `Mac` | N | N | – | – | N | N | – | – | N | N | – | N | N | – | N | – | N |
| `Kdf` | N | N | – | – | N | N | – | – | N | N | – | N | N | – | N | – | N |
| `Sign` | N | N | – | – | N | N | – | – | N | N | – | N | N | – | N | – | N |
| `Verify` | N | N | – | – | N | N | – | – | N | N | – | N | N | – | N | – | N |
| `KeyExchange` | N | N | – | – | N | N | – | – | N | N | – | N | N | – | N | – | N |
| `AsymmetricSeal` | N | N | – | – | N | N | – | – | N | N | – | N | N | – | N | – | N |
| `AsymmetricOpen` | N | N | – | – | N | N | – | – | N | N | – | N | N | – | N | – | N |
| `Offload` | – | – | – | – | R T1 | R T1 | – | – | R T1 | R T1 | – | R T1 | – | – | R T1 | – | R T1 |
<!-- matrix:end -->

Linux native AIO is an additional secondary route, not a primary column in
this matrix: `LinuxLibaio` runs `ReadDirect` and `WriteDirect` on registered
regular files opened with `O_DIRECT` and forwards cancellation through
`io_cancel`. It activates only beside a working Linux primary and after
`io_setup` succeeds; otherwise routing continues to the next available backend.

FreeBSD kernel AIO is the same kind of secondary: `BsdKernelAio` runs
`Read` and `Write` at an explicit offset, `ReadDirect`, `WriteDirect`,
`ReadvDirect`, `WritevDirect` (through `aio_readv` and `aio_writev`, probed
at startup and bounded by `MAX_IOV` and `_SC_IOV_MAX`), and `FsSync` on
registered regular files, and forwards cancellation through `aio_cancel`. It
activates beside the kqueue primary. Stream-position transfers, positioned
writes to an `O_APPEND` descriptor, borrowed descriptors and other file
types continue to the pool. Native runs cover FreeBSD 15.1 amd64 (ZFS and
UFS) and FreeBSD 15.2 arm64 (UFS). On NetBSD, which notifies by signal only
(`sys_aio.c` accepts `SIGEV_NONE` through `SIGEV_SA`, and `kern_event.c`
gives `EVFILT_AIO` no filter operations) and lacks `aio_readv`/`aio_writev`,
`BsdKernelAio` runs the scalar kinds and `FsSync` once the process claims a
real-time signal (T2, [kernel AIO](quirks.md#kernel-aio)) and declines
`ReadvDirect`/`WritevDirect` to the pool; native runs cover NetBSD 11.1
amd64 on FFS. OpenBSD and DragonFly keep file I/O on the pool: OpenBSD has
no POSIX AIO, and DragonFly's AIO system calls return `ENOSYS`
(`sys/kern/vfs_aio.c`).
`DarwinPosixAio` runs the scalar kinds, `ReadvDirect`/`WritevDirect` (when
`aio_readv`/`aio_writev` probe succeeds, from macOS 27), and `FsSync` on macOS 26 and later
via `SIGEV_KEVENT`, and falls back to `SIGEV_SIGNAL` on earlier macOS when
the process claims a standard signal with
`ProcessControlBlock::claim_aio_signal` (T2); without a claim, pre-26 macOS
leaves file I/O on the pool. Native runs cover macOS 27.3 arm64 (APFS) for
both `SIGEV_KEVENT` and the forced `SIGEV_SIGNAL` fallback, and the hosted
macOS 15 image for the natural one.

Windows IoRing is a secondary beside the IOCP primary, for files the
caller registers with `Engine::register_for_ioring`. `WinIoRing` runs
`Read` and `Write` at an explicit offset, `ReadDirect` and `WriteDirect`,
lowers transfers into slabs registered with `Engine::register_slab` to
`IORING_REF_REGISTERED` via `BuildIoRingRegisterBuffers` (refusing
replacement with `Busy` while transfers are in flight or when
`Config::registered_buffers` is full), bounds in-flight entries by
`Config::ring_entries`, and forwards cancellation through
`BuildIoRingCancelRequest`. IoRing refuses a handle associated with a
completion port, so such a file stays unassociated: IOCP declines it and
the pool serves its other kinds, `FsSync` included, because an IoRing
flush runs inside `SubmitIoRing` ([IoRing](quirks.md#windows-ioring)).
Ordinary registrations, synchronous handles, other file types and engines
whose IoRing probe fails keep the IOCP routes. Native runs cover Windows
Server 2025 (build 26100, IoRing version 4) and Windows 11 ARM64 (build
26200, IoRing version 4).

Windows Registered I/O is a secondary beside the IOCP primary, for IPv4 and
IPv6 TCP stream and UDP datagram sockets created with `WSA_FLAG_REGISTERED_IO`
and registered with `Engine::register_for_rio`. `Accept` on a flagged TCP
listener accepts into a flagged socket ready for `register_for_rio`. `WinRio`
runs `Send`, `Recv`, `SendMsg` (`RIOSendEx`) and `RecvMsg` (`RIOReceiveEx`,
single payload slice with driver-registered message metadata buffers) whose
payload buffers lie in a slab registered with `Engine::register_slab`.
`Config::rio_queue_depth` sets each socket's per-direction request-queue depth.
`WinRio` does not advertise `RecvZeroCopy` because Winsock/AFD copies from
NDIS buffers into the registered user buffer rather than guaranteeing NIC-to-user
zero-copy receive (P10). Such a socket refuses ordinary transfers, so the engine
routes its `Connect`, `Shutdown`, `SetOption` and `Bind` to IOCP and `Inline`
and refuses every other kind, `RecvMultishot` and receive streams included,
before any syscall. RIO cannot cancel a request, so cancelling closes the
socket ([RIO](quirks.md#windows-rio)). Other sockets keep the IOCP routes.
Native runs cover Windows Server 2025 (build 26100) and Windows 11 ARM64
(build 26200).

Both secondaries run in one engine with IOCP. Neither takes a descriptor
by default: a file opts in with `register_for_ioring` and a socket with
`register_for_rio`, and every other descriptor keeps the IOCP and pool
routes. `tests/kernel/windows/engine/coexistence.rs` covers each
secondary's own descriptors, a graph across IOCP, IoRing and RIO,
cancelling on one beside the other, teardown with both in flight, a
parked task waking for both, and engines without IOCP. Native runs cover
Windows Server 2025 (build 26100).

The [Darwin file I/O reference](darwin-file-io.md) lists the system's
file I/O interfaces, the ones that charon uses and why it leaves the others.

`SetOption` runs inline on Linux, Windows, FreeBSD, DragonFly, NetBSD, OpenBSD and Apple systems. The
[option catalogue](options.md#after-creation) lists the admitted targets
and option values.

`Compress` and `Decompress` require the additive `compression` Cargo feature;
`Checksum` requires `checksum`; `AeadEncrypt`, `AeadDecrypt`, `Hash`, `Mac`,
`Kdf`, `Sign`, `Verify`, `KeyExchange`, `AsymmetricSeal` and `AsymmetricOpen`
require `crypto` (all off by default; without their feature, `Engine::supports`
returns `false`). Small payloads within per-kind thresholds (`INLINE_AEAD_MAX` 4 KiB,
`INLINE_DECOMPRESS_MAX` 4 KiB, `INLINE_COMPRESS_MAX` 2 KiB, `INLINE_CHECKSUM_MAX` 16 KiB,
`INLINE_HASH_MAX`/`INLINE_MAC_MAX`/`INLINE_KDF_MAX` 1 KiB; empty only for public-key
`Sign`/`Verify`/`KeyExchange`/`AsymmetricSeal`/`AsymmetricOpen`) run `Inline`, and
larger payloads run on `CpuBound` (`rayon` feature) or `BlockingPool`. Graph-level
transform stages (`OpBuilder::compress`, `decompress`, `checksum`, `hash`, `mac_handoff`,
`sign_handoff`, `aead_seal_handoff`, `aead_open_handoff`, `asymmetric_seal_handoff`,
`asymmetric_open_handoff`) fuse linear pairs into `NodeOp::FusedCpuTransform`, and
TLS 1.3 record routes (`OpBuilder::tls_encrypt_buf`, `tls_encrypt_handoff`,
`tls_decrypt`) fuse independently per descriptor and direction onto Linux and
FreeBSD kTLS (`SendMsg` / `RecvMsg` with typed record-type control messages)
when installed via `Engine::enable_ktls` and fall back to the software AEAD
route otherwise; see [crypto, compression, checksums and direction-specific kTLS](architecture.md#crypto-compression-checksums-and-direction-specific-ktls).

The Solaris pool accepts stream-position vectored transfers on regular
files. It declines positioned vectored transfers before submission to
support Solaris releases without the corresponding libc entry points.

## Sparse memory

| Route | Implementation | Scope |
|---|---|---|
| `vm::sparse::CpuMemory` | Linux memfd, shared mapping, `msync`, `MADV_DONTNEED`, hole punching | Native CPU-backed spans; synchronous completion and cancellation before execution |
| Hardware sparse binding | Planned | Device-specific granularity, visibility, DMA ownership and cancellation require a native fixture ([#161](https://github.com/h3xc4t/charon/issues/161)) |

Other targets have no `CpuMemory` route. These operations have their own
staged interface and do not enter the syscall operation matrix.

## Inventory

The inventory classifies platform interfaces by caller-visible contract.
A public operation route can still be planned on a particular backend.
Internal machinery has no public `SyscallOpKind`. Gated extensions require their documented
opt-in. A refused entry needs a defined contract before it can be exposed.

### Linux: io_uring

Every opcode below `IORING_OP_LAST` in the kernel headers `linux-raw-sys`
0.12.1 was generated from (63 opcodes). Generated from `src/coverage.rs`;
`every_opcode_is_listed` fails when a newer `linux-raw-sys` adds one,
until it is classified here. Kinds that use no opcode of their own:
`ReadDirect` and `WriteDirect` (a read or write on an `O_DIRECT`
descriptor), `WatchVnode` (a read on an inotify descriptor), `SignalWait`
(a read on a signalfd); `CopyFileRange`, `ResolveDns`, `VmCommit`,
`VmDecommit`, `MemMap` and `MemUnmap` have no opcode and run on the pool
(`copy_file_range(2)`, the resolver, only with `Quirks::DNS_MAY_BLOCK`,
Q5; `mprotect(2)` with `madvise(2)`, a commit on the kqueue systems only
with `Quirks::LAZY_COMMIT`, Q6. Mapping uses `mmap(2)` then `mremap(2)`
on Linux. Fixed replacement on kqueue systems uses `mmap(2)` with
`MAP_FIXED`, under Q7 for file mappings or Q15 for decommit); `MemCopy`, a copy
between two buffers, is the CPU's, run `Inline` up to 4 KiB and above
it on `CpuBound` (rayon's global pool, `rayon` feature), or on the pool
without it.

<!-- uring:begin -->
| # | Opcode | Does | Disposition | Kind |
|---|---|---|---|---|
| 0 | `IORING_OP_NOP` | no operation | Internal | — |
| 1 | `IORING_OP_READV` | vectored read | Public operation route | `Readv` |
| 2 | `IORING_OP_WRITEV` | vectored write | Public operation route | `Writev` |
| 3 | `IORING_OP_FSYNC` | flush a file | Public operation route | `FsSync` |
| 4 | `IORING_OP_READ_FIXED` | read into a registered buffer | Internal | — |
| 5 | `IORING_OP_WRITE_FIXED` | write from a registered buffer | Internal | — |
| 6 | `IORING_OP_POLL_ADD` | readiness wait; also `FenceWait` | Public operation route | `PollReady` |
| 7 | `IORING_OP_POLL_REMOVE` | remove a readiness wait | Internal | — |
| 8 | `IORING_OP_SYNC_FILE_RANGE` | flush part of a file | Public operation route | `SyncFileRange` |
| 9 | `IORING_OP_SENDMSG` | send a message (addresses, control data) | Public operation route | `SendMsg` |
| 10 | `IORING_OP_RECVMSG` | receive a message | Public operation route | `RecvMsg` |
| 11 | `IORING_OP_TIMEOUT` | timer | Public operation route | `Timeout` |
| 12 | `IORING_OP_TIMEOUT_REMOVE` | remove or update a timer | Internal | — |
| 13 | `IORING_OP_ACCEPT` | accept a connection | Public operation route | `Accept` |
| 14 | `IORING_OP_ASYNC_CANCEL` | cancel a request | Internal | — |
| 15 | `IORING_OP_LINK_TIMEOUT` | timeout for a linked request | Public operation route | `LinkTimeout` |
| 16 | `IORING_OP_CONNECT` | connect a socket | Public operation route | `Connect` |
| 17 | `IORING_OP_FALLOCATE` | allocate file space | Public operation route | `Fallocate` |
| 18 | `IORING_OP_OPENAT` | open a path | Public operation route | `OpenAt` |
| 19 | `IORING_OP_CLOSE` | close a descriptor | Public operation route | `Close` |
| 20 | `IORING_OP_FILES_UPDATE` | update registered files | Internal | — |
| 21 | `IORING_OP_STATX` | file metadata | Public operation route | `Statx` |
| 22 | `IORING_OP_READ` | read | Public operation route | `Read` |
| 23 | `IORING_OP_WRITE` | write | Public operation route | `Write` |
| 24 | `IORING_OP_FADVISE` | advise about file access | Public operation route | `FileAdvise` |
| 25 | `IORING_OP_MADVISE` | advise about memory | Public operation route | `MemAdvise` |
| 26 | `IORING_OP_SEND` | send on a socket | Public operation route | `Send` |
| 27 | `IORING_OP_RECV` | receive on a socket | Public operation route | `Recv` |
| 28 | `IORING_OP_OPENAT2` | open a path with resolve flags | Public operation route | `OpenAt` |
| 29 | `IORING_OP_EPOLL_CTL` | change an epoll set | Internal | — |
| 30 | `IORING_OP_SPLICE` | move data through a pipe | Public operation route | `Splice` |
| 31 | `IORING_OP_PROVIDE_BUFFERS` | provide buffers for selection | Internal | — |
| 32 | `IORING_OP_REMOVE_BUFFERS` | remove provided buffers | Internal | — |
| 33 | `IORING_OP_TEE` | duplicate pipe contents | Public operation route | `Tee` |
| 34 | `IORING_OP_SHUTDOWN` | shut down a connection | Public operation route | `Shutdown` |
| 35 | `IORING_OP_RENAMEAT` | rename a path | Public operation route | `RenameAt` |
| 36 | `IORING_OP_UNLINKAT` | remove a path | Public operation route | `UnlinkAt` |
| 37 | `IORING_OP_MKDIRAT` | create a directory | Public operation route | `MkdirAt` |
| 38 | `IORING_OP_SYMLINKAT` | create a symbolic link | Public operation route | `SymlinkAt` |
| 39 | `IORING_OP_LINKAT` | create a hard link | Public operation route | `LinkAt` |
| 40 | `IORING_OP_MSG_RING` | post to another ring | Internal | — |
| 41 | `IORING_OP_FSETXATTR` | set an extended attribute (descriptor) | Public operation route | `FSetXattr` |
| 42 | `IORING_OP_SETXATTR` | set an extended attribute (path) | Public operation route | `SetXattr` |
| 43 | `IORING_OP_FGETXATTR` | read an extended attribute (descriptor) | Public operation route | `FGetXattr` |
| 44 | `IORING_OP_GETXATTR` | read an extended attribute (path) | Public operation route | `GetXattr` |
| 45 | `IORING_OP_SOCKET` | create a socket | Public operation route | `Socket` |
| 46 | `IORING_OP_URING_CMD` | driver-specific command (NVMe, sockets) | Gated extension | `RawUringCmd` |
| 47 | `IORING_OP_SEND_ZC` | zero-copy send | Public operation route | `SendZeroCopy` |
| 48 | `IORING_OP_SENDMSG_ZC` | zero-copy message send | Public operation route | `SendMsgZeroCopy` |
| 49 | `IORING_OP_READ_MULTISHOT` | repeated reads into provided buffers | Public operation route | `ReadMultishot` |
| 50 | `IORING_OP_WAITID` | wait for a child process | Public operation route | `WaitChild` |
| 51 | `IORING_OP_FUTEX_WAIT` | wait on a futex | Public operation route | `FutexWait` |
| 52 | `IORING_OP_FUTEX_WAKE` | wake futex waiters | Public operation route | `FutexWake` |
| 53 | `IORING_OP_FUTEX_WAITV` | wait on several futexes; `FutexWait` names one word | Not exposed | — |
| 54 | `IORING_OP_FIXED_FD_INSTALL` | turn a registered file into a descriptor | Internal | — |
| 55 | `IORING_OP_FTRUNCATE` | truncate a file | Public operation route | `Truncate` |
| 56 | `IORING_OP_BIND` | bind a socket | Public operation route | `Bind` |
| 57 | `IORING_OP_LISTEN` | listen on a socket | Public operation route | `Listen` |
| 58 | `IORING_OP_RECV_ZC` | zero-copy receive | Public operation route | `RecvZeroCopy` |
| 59 | `IORING_OP_EPOLL_WAIT` | wait on an epoll set | Internal | — |
| 60 | `IORING_OP_READV_FIXED` | vectored read into registered buffers | Internal | — |
| 61 | `IORING_OP_WRITEV_FIXED` | vectored write from registered buffers | Internal | — |
| 62 | `IORING_OP_PIPE` | create a pipe | Public operation route | `Pipe` |
<!-- uring:end -->

On Linux, registered TCP `ConnectWithSetup` uses the io_uring or epoll
`Connect` route and applies its [supported options](options.md#after-creation)
before success. Empty setup follows the usual `Connect` routes.

Kernels beyond the pinned opcode inventory can expose
`IORING_OP_URING_CMD128` (64). It is a T3 `RawUringCmd` route when the engine
can create an `IORING_SETUP_SQE_MIXED` ring and probe the opcode.

### Windows

The inventory uses `windows-sys` 0.101.0 for the `IORING_OP_CODE` values,
`RIO_EXTENSION_FUNCTION_TABLE` and overlapped function signatures.
Native tests verify implemented routes.

Registered TCP `ConnectWithSetup` uses the IOCP `ConnectEx` route, sets
`SO_UPDATE_CONNECT_CONTEXT`, then applies its
[supported options](options.md#after-creation) before success.

**IoRing** (`WinIoRing`)

<!-- win-ioring:begin -->
| Operation | Disposition |
|---|---|
| `IORING_OP_NOP` | Internal |
| `IORING_OP_READ` | `Read` |
| `IORING_OP_REGISTER_FILES` | Internal registration |
| `IORING_OP_REGISTER_BUFFERS` | Internal registration |
| `IORING_OP_CANCEL` | Internal cancellation |
| `IORING_OP_WRITE` | `Write` |
| `IORING_OP_FLUSH` | Refused. Flush blocks inside `SubmitIoRing`. `FsSync` uses the pool |
<!-- win-ioring:end -->

**Registered I/O** (`WinRio`)

<!-- win-rio:begin -->
| Function | Disposition |
|---|---|
| `RIOReceive` | `Recv` |
| `RIOReceiveEx` | `RecvMsg` |
| `RIOSend` | `Send` |
| `RIOSendEx` | `SendMsg` |
| `RIOCloseCompletionQueue` | Internal queue management |
| `RIOCreateCompletionQueue` | Internal queue management |
| `RIOCreateRequestQueue` | Internal queue management |
| `RIODequeueCompletion` | Internal completion drain |
| `RIODeregisterBuffer` | Internal registration |
| `RIONotify` | Internal wakeup |
| `RIORegisterBuffer` | Internal registration |
| `RIOResizeCompletionQueue` | Unused internal queue management |
| `RIOResizeRequestQueue` | Unused internal queue management |
<!-- win-rio:end -->

**Completion ports** (`WinIocp`): the calls in `kernel32`, `ws2_32` and
`mswsock`, and the Winsock extension pointers.

| Call | Kind |
|---|---|
| `ReadFile` | `Read`, `ReadDirect` |
| `WriteFile` | `Write`, `WriteDirect` |
| `WSARecv` | `Recv` |
| `WSASend` | `Send` |
| `AcceptEx` (`LPFN_ACCEPTEX`) | `Accept` |
| `ConnectEx` (`LPFN_CONNECTEX`) | `Connect` (binds a socket never bound first) |
| `shutdown` (synchronous) | `Shutdown` |
| `TransmitFile` (`LPFN_TRANSMITFILE`) | Refused for `SendZeroCopy` (file-to-socket only; workstation 2-op concurrency throttle) |
| `ReadDirectoryChangesW` | `WatchVnode` (directory watches on IOCP-associated handles) |
| `PostQueuedCompletionStatus` | Internal wakeup |
| `CancelIoEx` | Internal cancellation |
| `GetAddrInfoExW` | `ResolveDns` (its completion routine posts to the port; canceled pending lookups discard their results) |
| `ReadDirectoryChangesExW` | Absent: it adds file attributes that `WatchVnode` does not report |
| `ReadFileScatter`, `WriteFileGather` | `ReadvDirect`, `WritevDirect` (requires `FILE_FLAG_NO_BUFFERING` + page-aligned buffers; buffered `Readv`/`Writev` runs on the pool) |
| `ReadFileEx`, `WriteFileEx` | `Read`, `Write`, `ReadDirect`, `WriteDirect` on handles no port holds, behind `Quirks::ALERTABLE_WAITS` ([alertable I/O](#alertable-io)) |
| `DeviceIoControl` | `RawIoctl` (T3, `FSCTL_GET_COMPRESSION` through `SyscallOp::DeviceIoControl`) |
| `LockFileEx` | `LockFile` (waiting on the completion port, failing at once on `Inline`; a cancelled wait takes no lock) |
| `UnlockFileEx` (synchronous, on `Inline` or at once on the port driver) | `UnlockFile` |
| `ConnectNamedPipe` | `PipeConnect` (`ERROR_PIPE_CONNECTED` completes it at once) |
| `DisconnectNamedPipe` (synchronous, on `Inline` or at once on the port driver) | `PipeDisconnect` |
| `TransactNamedPipe`, `CallNamedPipeW` | Compositions of `Write` and `Read` on a message-mode pipe |
| `SetCommState`, `SetCommTimeouts`, `PurgeComm` | `SerialControl` on `Inline` ([serial devices](quirks.md#serial-devices)) |
| `WSARecvFrom`, `WSASendTo` | Absent: `WSARecvMsg` and `WSASendMsg` serve `RecvMsg` and `SendMsg` with control data |
| `WSASendMsg` (`LPFN_WSASENDMSG`) | `SendMsg` |
| `LPFN_WSARECVMSG` | `RecvMsg` |
| `LPFN_DISCONNECTEX` | Not exposed: `TF_REUSE_SOCKET` hands a used socket to a later `AcceptEx` or `ConnectEx`, which takes fresh sockets; `Shutdown` and `Close` end a connection |
| `LPFN_TRANSMITPACKETS` | Refused for `SendZeroCopy` (workstation 2-op concurrency throttle; no per-buffer release contract) |
| `WSAIoctl` | Gated extension for arbitrary controls. Internal for extension discovery |
| `WSASetSocketSecurity`, `WSAQuerySocketSecurity`, `WSASetSocketPeerTargetName`, `WSADeleteSocketPeerTargetName` | Socket security extensions require an option and privilege contract |
| `WSAConnectByList`, `WSAConnectByNameA`, `WSAConnectByNameW` | Compositions of address resolution and connection |
| `WSAProviderConfigChange` | Not exposed: a process-wide provider notification with no operand; a route needs a caller contract for its notification handle |
| `GetAddrInfoExA`, `SetAddrInfoExA`, `SetAddrInfoExW` | `GetAddrInfoExA` duplicates the Unicode resolver route. Namespace updates need a separate contract |
| `GetQueuedCompletionStatus`, `GetQueuedCompletionStatusEx`, `GetOverlappedResult`, `GetOverlappedResultEx`, `WSAGetOverlappedResult`, `GetAddrInfoExOverlappedResult`, `BindIoCompletionCallback`, `ProcessSocketNotifications`, `WPUCompleteOverlappedRequest` | machinery, not operations |

Additional Windows libraries with overlapped calls require a separate
caller contract before exposure:
`cldapi` (cloud-file placeholders, 6), `clfsw32` (the Common Log File
System, 14), `fltlib` (`FilterGetMessage`), `httpapi` (the kernel HTTP
server, 17), `iphlpapi` (address and route change notifications, 7),
`ktmw32` (`GetNotificationResourceManagerAsync`), `mqrt` (Message Queuing, 3),
`peerdist` (BranchCache, 14), `qwave` (quality of service, 4), `virtdisk`
(virtual disks, 9), `winusb` (8) and `wnvapi` (1).

### kqueue

On every kqueue system, registered TCP `ConnectWithSetup` uses the kqueue
`Connect` route and applies its [supported options](options.md#after-creation)
before success. Native runs cover macOS, FreeBSD, NetBSD 11.1, an OpenBSD
8.0 snapshot and DragonFly 6.4.2 amd64; the DragonFly runs use packaged
Rust below the MSRV ([native runs](native-runs.md#recorded-runs)).
Apple's other systems follow their kernel sources; iOS passes
cross-target Clippy, and tvOS, watchOS and visionOS are not compiled.

NetBSD and OpenBSD share the BSD cells with these limits:

- The wakeup is `EVFILT_USER` through `libc`, since `rustix` 1.1.6 has no
  user filter there. On a kernel without the filter, engine startup fails
  with the `kevent` error unless the configuration excludes kqueue.
- `SendMsg` and `RecvMsg` use kqueue readiness as on FreeBSD, verified
  natively. `SendHandles`, `RecvHandles` and `WatchVnode` run on kqueue, as
  on DragonFly. `CopyFileRange` is refused (no system call). `RawFcntl` uses each system's closed command table
  (`src/sys/fcntl.rs`), verified natively.
- Registering a blocking internet socket fails with `Unsupported`: `fstat`
  numbers only Unix-domain sockets, so charon cannot tell whether two
  registrations share its mode ([Q8](quirks.md#q8-a-sockets-blocking-mode-is-shared-by-its-duplicates)).
  A non-blocking one registers.
- OpenBSD has no `sigtimedwait`, so `SignalWait` takes signals as on Apple
  systems, behind `SIGNAL_WAIT_MAY_BLOCK` (Q2). OpenBSD also has no direct
  I/O (`CacheMode::Direct` is refused) and no TCP keepalive tuning.

Filter availability comes from `libc` 0.2.191. Native macOS tests exercise
the driver's readiness, timer and opted-in signal paths. This inventory
also lists filters that charon has yet to use. The Apple AIO entry records
macOS kernel support for the filter in addition to the ABI constant.

<!-- kqueue:begin -->
| Filter | Apple | FreeBSD | NetBSD | OpenBSD | DragonFly | Kind |
|---|---|---|---|---|---|---|
| `EVFILT_READ` | yes | yes | yes | yes | yes | `Read`, `Recv`, `Accept`, `PollReady` |
| `EVFILT_WRITE` | yes | yes | yes | yes | yes | `Write`, `Send`, `Connect`, `PollReady` |
| `EVFILT_TIMER` | yes | yes | yes | yes | yes | `Timeout` |
| `EVFILT_VNODE` | yes | yes | yes | yes | yes | `WatchVnode` on all kqueue targets |
| `EVFILT_SIGNAL` | yes | yes | yes | yes | yes | `SignalWait`; also `BsdKernelAio` on NetBSD and `DarwinPosixAio` on macOS before 26 (with a claimed signal) |
| `EVFILT_USER` | yes | yes | yes | yes | yes | Internal wakeup |
| `EVFILT_AIO` | macOS 26+ | yes | constant only | constant only | constant only | `Read`, `Write`, `ReadDirect`, `WriteDirect`, `ReadvDirect`, `WritevDirect` and `FsSync` through `BsdKernelAio` on FreeBSD and `DarwinPosixAio` on macOS 26+ (`ReadvDirect` and `WritevDirect` on macOS 27+) |
| `EVFILT_PROC` | yes | yes | yes | yes | yes | `WaitChild` (`NOTE_EXIT`) |
| `EVFILT_FS` | yes | yes | yes | no | yes | System-wide mount/unmount filter (separate from per-descriptor `WatchVnode`) |
| `EVFILT_EXCEPT` | yes | no | no | yes | yes | Not exposed: out-of-band data readiness (`NOTE_OOB`); no typed operation reads urgent data |
| `EVFILT_MACHPORT` | yes | no | no | no | no | Not exposed: a Mach port is not a descriptor; a route needs a port right ownership contract |
| `EVFILT_VM` | yes | no | no | no | no | Not exposed: system memory-pressure notification with no operand or completion owner |
| `EVFILT_PROCDESC` | no | yes | no | no | no | Absent: `EVFILT_PROC` serves `WaitChild` |
| `EVFILT_LIO` | verified on macOS 27.3 | yes | no | no | no | Evaluated and not used: XNU consumes per-item jobs on `EVFILT_LIO` (losing byte counts); FreeBSD adds head-of-line blocking and partial-admission ambiguity |
| `EVFILT_SENDFILE` | no | yes | no | no | no | Refused for `SendZeroCopy` (file-to-socket `sendfile(2)` notification only) |
| `EVFILT_EMPTY` | no | yes | yes | no | no | Not exposed: send-buffer drain readiness; `Send` completions already report accepted bytes |
| `EVFILT_DEVICE` | no | no | no | yes | no | Device extension requiring an operand contract |
<!-- kqueue:end -->

### Event ports

illumos and Solaris use event ports as the primary (`SolarisEventPorts`,
`src/sys/event_ports.rs`). The driver takes `Read`, `Write`, `Readv` and
`Writev` on descriptors already non-blocking, `Recv` and `Send` on sockets
(`MSG_DONTWAIT`, `MSG_NOSIGNAL`), `SendMsg` and `RecvMsg` on datagram
sockets (`MSG_DONTWAIT`), `Accept` and `Connect` on non-blocking
sockets, and `Timeout`. Accept, receive and read streams run on the engine's
loop over `Accept`, `Recv` and `Read`. It declines storage, and blocking pipes and
terminals, which the pool takes only behind `POOL_MAY_WAIT`. Native runs
cover OmniOS r151060 amd64 in QEMU, emulated and with KVM
([native runs](native-runs.md#recorded-runs)). Oracle Solaris is
cross-checked with Clippy only.

| Source or mechanism | Use |
|---|---|
| `PORT_SOURCE_FD` | `Read`, `Write`, `Readv`, `Writev`, `Recv`, `Send`, `SendMsg`, `RecvMsg`, `Accept`, `Connect`, `PollReady`: one-shot associations carrying the completion cookie |
| `PORT_SOURCE_USER` (`port_send`) | Internal wakeup; a full port (`EAGAIN`) already holds events that end the wait |
| `PORT_SOURCE_FILE` | `WatchVnode`, behind `Quirks::WATCH_MISSES_TRUNCATION` ([quirks](quirks.md#file-events-on-event-ports)) |
| `PORT_SOURCE_TIMER` | Not used: timers bound `port_getn` from the engine's deadline queue |
| `PORT_SOURCE_AIO` | Not exposed: needs a POSIX AIO ownership contract |
| `/dev/poll` | A primary of its own, `SolarisDevPoll` ([below](#devpoll)) |

`WaitChild` associates the `psinfo` file of the child
([quirks](quirks.md#child-waits-on-event-ports)). `SignalWait` has no event-port route.

Event ports stay the default over [`/dev/poll`](#devpoll), which costs a removal
write after each operation where event ports drop the association on delivery.
One-shot round trips over pipes measured `/dev/poll` at 0.76 of the event-port cost
per event with 64 pipes and 0.96 with 8, but under QEMU TCG emulation, which
distorts system-call cost. A measurement on hardware is deferred to
[#42](https://github.com/h3xc4t/charon/pull/42).

### Redox

Redox uses `/scheme/event` (`RedoxEvent`) for sequential `Read`/`Write`
on nonblocking pipes and connected stream sockets, `Send`/`Recv` on those
sockets, `SendMsg`/`RecvMsg` on [nonblocking IPv4 UDP sockets](quirks.md#udp-on-redox),
and `Timeout`. The engine builds `RecvMultishot` and
`ReadMultishot` streams from single shots. It routes regular files and namespace work through
the pool. It uses raw `SYS_READ`, `SYS_WRITE`, `SYS_READ2` and `SYS_WRITE2`
for scalar transfers. Readiness attempts use `RwFlags::NONBLOCK` without
changing the descriptor's mode. Task adapters monitor the event queue fd.
Direct I/O and several other calls [have no working
mechanism](quirks.md#calls-redox-does-not-carry-out). `VmCommit` needs
`Quirks::LAZY_COMMIT` and `VmDecommit` needs
`Quirks::DECOMMIT_MAY_LOSE_GRANULES`. A vectored transfer is
one system call per segment, because relibc gathers and scatters buffers through
userspace, including read destinations. The event primary runs it on pipes and
streams, where it ends at the first segment that would wait, and the pool on
regular files. File locks are unavailable because relibc's `flock` reports
success without locking. The event primary also accepts connections; it
declines terminals and Unix-domain datagram sockets. `Statx` opens the
path with `O_PATH` and calls `fstat`, as relibc's `fstatat` does. The pool-only mode remains selectable.

### Socket families and message I/O

The [socket catalogue](sockets.md) owns the contract of each family. These
are the routes built for them:

- **VM sockets (`AF_VSOCK` / `VsockAddress`):** shipped for streams on Linux
  (io_uring, epoll, pool) and Apple (`cfg(target_vendor = "apple")`, kqueue, pool;
  bare macOS hosts lack a transport and refuse creation with `ENODEV`).
- **Hyper-V sockets (`AF_HYPERV` / `HyperVAddress`):** shipped for streams on
  Windows (`Inline` bind and listen, IOCP `ConnectEx` and `AcceptEx`) and
  FreeBSD guests (`Inline`, kqueue). Windows addresses a partition and service
  GUID, FreeBSD a port.
- **Netlink and routing sockets (`AF_NETLINK` / `NetlinkAddress`, `AF_ROUTE`):**
  shipped on Linux (`SocketDomain::Netlink`, `Datagram`/`Raw`, `BlockingPool`
  bind, `Connect`, `Send`/`Recv`, `NetlinkRecords`/`NetlinkReplyTracker`) and
  BSD, Apple, and System V (`SocketDomain::Route`, `SocketType::Raw` only,
  `Write`/`Recv`, `RouteRecords`/`RouteReplyTracker`); verified natively on
  macOS and Linux arm64 (remaining BSD and System V targets tracked in #42).
- **Linux packet and CAN sockets:** `AF_PACKET` raw and cooked sockets with
  typed `PacketAddress`/`PacketProtocol`, and `AF_CAN` raw, ISO-TP and J1939
  domains with typed `CanAddress`/`CanProtocol` plus classical, FD and XL
  frame codecs. `Inline` declines packet and CAN binds, so they run on the
  pool; connects use the existing platform route. Kernel tests exercise the
  packet privilege boundary and probe CAN support.
  NetBSD exposes only the raw classical CAN boundary and probes the family at
  socket creation. The NetBSD 11.1 GENERIC kernel leaves `options CAN` out and
  refuses the socket; a kernel built with it remains unverified.
- **Linux packet rings:** `AF_XDP` is [`XdpSocket`](sockets.md#af_xdp-sockets-linux). AF_PACKET
  `PACKET_MMAP`/`TPACKET_V3` is [`PacketReceiveRing` and
  `PacketTransmitRing`](sockets.md#packet-rings-linux), outside the engine.
- **Linux USB:** [`UsbBulk`](quirks.md#usb-bulk-transfers) runs bulk transfers outside the
  engine. Control, interrupt and isochronous transfers, bulk streams and other systems are
  not covered.
- **Linux RDMA:** reliable messages and one-sided reads and writes are
  [`RdmaConnection`](sockets.md#rdma-connections-linux), outside the engine, with the
  `rdma` feature. [`RdmaDatagramSocket`](sockets.md#rdma-datagrams-linux) sends unreliable
  datagrams.
- **Windows datagrams:** `WSASendMsg` and `WSARecvMsg` on IOCP, `RIOSendEx` and
  `RIOReceiveEx` on registered I/O.
- **Cross-process handle and buffer passing (`SendHandles`, `RecvHandles`):**
  shipped on Linux (io_uring/epoll), BSDs (FreeBSD, NetBSD, OpenBSD and DragonFly
  kqueue), macOS (kqueue; receive requires Q13), illumos and Solaris (event ports and
  `/dev/poll`; receive requires Q13 on Solaris), `poll` on each of them, and Windows (IOCP over registered
  `AF_UNIX` streams with `DuplicateHandle` and Q14 `WSADuplicateSocketW`); see
  the matrix and [socket catalogue](sockets.md).
