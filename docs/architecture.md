# Charon architecture

Charon is a completion-based syscall router. An engine accepts a typed operation,
selects a backend that can honour it, and returns the operation's resources in
a terminal completion. Each engine belongs to one thread. All engines in a
process borrow the same caller-owned `ProcessControlBlock`.

## Contract

Promise IDs are stable. The default configuration keeps all ten. Each opt-in
names its exceptions and the caller's obligations in [Operating-system quirks](quirks.md).

| ID | Guarantee |
|---|---|
| P1 | Safe calls preserve Rust memory safety. No live reference aliases a foreign writer. Memory stays valid while a backend can reach it. Only an explicit unsafe opt-in may transfer a safety obligation. |
| P2 | Each accepted single-shot operation yields exactly one terminal completion, in arbitrary order. Rejection yields none. Streams use a separate item and terminal-event API. |
| P3 | Immediate rejection returns the original operation or graph intact. Exhausted capacity yields `Busy`, stale registrations yield `BadDescriptor`, and unavailable routes yield `Unsupported`. |
| P4 | Every resource outlives its last native access. Teardown drains work and joins workers, including during unwinding. When quiescence cannot be established, retain the affected memory indefinitely. |
| P5 | Admission reserves space for terminal results, including cancellation, wakeups, zero-copy notifications and multishot headroom. Report effective capacity to the caller. |
| P6 | The engine thread performs bounded work apart from explicit waits. Inline accepts only targets known to finish promptly. Readiness drivers check nonblocking status or bound transfers using the platform's guarantees. A blocking kqueue descriptor needs exclusive access or nonblocking mode if another reader can drain it. Event ports take only descriptors already nonblocking, socket calls with `MSG_DONTWAIT`, and sockets registration made nonblocking. |
| P7 | Check access mode before a readiness wait. A transfer incompatible with the descriptor fails immediately. |
| P8 | Workers accept terminating work by default. Operations that may block indefinitely require a documented opt-in. |
| P9 | Kernel associations require explicit registration, including Windows pipes and sockets attached to an IOCP; unregistering removes the association. |
| P10 | Execute the requested semantics, including the mechanism when named. Reject incompatible inputs and unavailable routes. Any weaker route requires an explicit opt-in. |

### File positions

Use `IoPosition::At` with a registered seekable descriptor and a checked
`FileOffset` for explicit reads and writes. These operations leave the
file cursor unchanged. Use `Endpoint::at` for Transfer and a checked
`FileOffset` for direct I/O. Direct I/O validates alignment at submission. `IoPosition::Current` and `IoPosition::Sequential`
request the backend's current-position semantics. A backend may refuse
a seekable cursor it cannot honor.

Buffered legacy variants also validate explicit offsets at admission.
Values above `i64::MAX` are refused in immediate, staged, linked and
graph submission. In particular, an explicit value cannot become
io_uring's current-position sentinel. Staging leaves the cursor untouched.
Linked operations that use the cursor observe the preceding links'
position updates when the backend supports linked execution.

### Filesystem operations on Windows

The blocking pool routes handle-relative `OpenAt`, `Statx`, `MkdirAt`,
`UnlinkAt`, `RenameAt` and descriptor `Fallocate` on local disk volumes.
Path operations require a live local directory handle (`dir: Some(...)`)
and a single UTF-8 child name (or an empty path for `Statx` on `dir`),
retaining the directory handle until completion so lookups follow directory
identity across renames. Unanchored paths, separators, stream syntax and
trailing dots or spaces are rejected before side effects. `OpenAt`,
`MkdirAt`, `UnlinkAt` and `RenameAt` do not follow a final reparse point;
`Statx` honors `Symlinks::Follow` vs `Symlinks::DoNotFollow` and leaves
POSIX `permissions` as `None`. `UnlinkAt` and `RenameAt` use POSIX
semantics on NTFS (`FileDispositionInformationEx` and
`FileRenameInformationEx`). `Fallocate` never shortens EOF on
`Reserve` or `ReserveKeepSize`, zeroes ranges via `FSCTL_SET_ZERO_DATA`
for `ZeroRange`, and requires a sparse file for `PunchHole`.

### Outcomes and limits

`TerminalOutcome` distinguishes success, cancellation and failure. Preserve the
raw OS error and report known byte counts, committed effects, partial loss or
uncertainty. A sequential source may lose bytes already consumed when its sink
fails. A seekable source can retry at the same offset.

Readiness and timers can withdraw pending waits without effect. IOCP uses
`CancelIoEx` and the completion packet's byte count for transfers. File locks
and pipe connections always report zero bytes. io_uring cancellation
races the real result. An interrupted operation with uncertain effects keeps
that uncertainty. A linked timeout terminates when its deadline or bounded
operation ends. A zero-copy send holds its buffer through the release
notification. The pool can withdraw a queued job. Started copies run to
completion. Dropping a ticket never releases in-flight memory.

An internal quota rejects at submission. A system limit yields `LimitReached`
with `NoEffect` only when the route can guarantee this result. Refuse routes
that can damage state at a limit unless a documented opt-in accepts it. Keep
file-size signal disposition explicit. See [limits and signal policy](quirks.md).

## Engine and routing

`Engine::scope` sets up slots, queues, registered files and reservations,
handoff buffers, graph records, repeaters, workers and the primary driver's
notifier. Allocation budgets follow the configured capacity. The kernel may
reduce effective capacity. Keep allocator metadata in host memory. Index
driver state by slot and validate its generation on every completion.

`submit` starts work eagerly. Reserve a slot before offering work. A driver
may decline only before any side effect. Backpressure from a full driver
returns the operation. `queue`, `flush` and `submit_chain` batch operations
that carry no short descriptor borrow. `submit_portable_chain` uses the
bounded graph scheduler across active backends, with native link deadlines
where available. A failure, cancellation or short transfer that requires a
full result ends later operations. `reap` collects completions and
`wait` also blocks. `Remote` wakes the engine across threads. Workers post
results before notifying, and the engine resets the notifier before draining.

`OP_BACKEND_TABLE` intersects the operation's candidate mask with the enabled,
implemented, successfully probed backends. Visit bits in priority order.
Inline handles bounded work during submission. On Linux, Windows, FreeBSD,
DragonFly and Apple systems, it can update `TCP_NODELAY` on a registered TCP
stream. A graph applies that update when its node starts after its
dependencies succeed. An independent submission does not serialize with other
in-flight operations on the socket. Inline also binds and listens on IP,
Unix-domain, supported Bluetooth, Linux/Apple VM (`AF_VSOCK`) and
Windows/FreeBSD Hyper-V (`AF_HYPERV`) sockets; Windows Bluetooth supports
RFCOMM only. A bind to a Unix-domain path
creates a file and a bind to a Linux `NetlinkAddress` runs on the pool
under P6. Where `Inline` is off, io_uring binds and listens on the same
sockets (`IORING_OP_BIND`, `IORING_OP_LISTEN`, Linux 6.11) and declines the
rest, as `bounded_socket_call` decides for both. [Netlink reply decoding](sockets.md) validates error codes before OS error conversion.
Linux packet and CAN binds also decline Inline under P6 and run
on the pool. The typed Linux `PacketAddress` and `CanAddress` and NetBSD
raw `CanAddress` share the socket bind/connect and name-decoding paths;
`socket_parts` checks packet raw/cooked, CAN and Bluetooth protocol/type
pairs before creation. Windows IOCP probes RFCOMM `ConnectEx` and
`AcceptEx` independently; Windows L2CAP is absent. `XdpSocket` runs
`AF_XDP` rings, `RdmaConnection` verbs queues and [`UsbBulk`](quirks.md#usb-bulk-transfers)
transfers outside the engine. The primary connects to a path only
with Q12, since the lookup runs on the engine thread (Windows IOCP runs a blocking `connect`, since
`ConnectEx` needs a bound socket). Bluetooth connects use the primary;
Windows RFCOMM uses IOCP extension probes (see [sockets](sockets.md)). One primary owns the wait
(io_uring or epoll on Linux, kqueue on Apple/BSD, event ports on illumos and
Solaris, or `/dev/poll` there without them, the event scheme on Redox, IOCP on
Windows, or `poll` on any Unix but Redox where none of these is allowed or works). The engine
eagerly builds two fixed-capacity `heapless::Vec` groups, each sized for the
largest platform's kernel backend set. Index zero of the registered group is
the primary wait target. A compatible backend binds its wakeup to that target
through a kernel mechanism. Linux io_uring polls epoll's readiness fd when both
are active. A backend that needs an independent wait uses a scoped bridge
thread from the second group. The engine thread drains each backend's
completions after processing the primary wakeup. Secondary drivers track
per-backend registrations in `RegistrationNamespace`, filter duplicate/stale
cookies in `ActiveRegistry`, and coalesce software wakeups through
`DrainGate` (arm before submit, publish before notify, consume wake before
drain, loop on `DrainingDirty`). `Flight::backend` names the sole cancellation
target, and secondary flights retain every registered descriptor until
terminal completion.
Linux native AIO is another secondary: `ReadDirect` and `WriteDirect` on
registered regular files opened with `O_DIRECT` use `IOCB_FLAG_RESFD` to
notify that same primary. It activates only when a Linux primary and
`io_setup` probe succeed; it never owns a blocking wait or starts a worker.
Kernel AIO is the kqueue counterpart on FreeBSD and macOS 26 and later:
positioned transfers and `fsync` on registered regular files post
`EVFILT_AIO` to the driver's own kqueue, which the kqueue primary watches,
so it also adds no thread. On Darwin, cancellation leaves the request in
flight until its normal completion because XNU can suppress the canceled
event. On NetBSD the requests raise a real-time signal the process claimed
(T2), which that kqueue watches with `EVFILT_SIGNAL`. The drain then asks
`aio_error` about each request in flight.
Windows IoRing is the IOCP counterpart for positioned transfers on files
registered with `register_for_ioring`, which leaves them unassociated
because IoRing refuses port-associated handles. Slabs registered with
`Engine::register_slab` are pinned with `BuildIoRingRegisterBuffers`, so
positioned transfers into their slices lower to `IORING_REF_REGISTERED`.
Its completion event wakes a thread-pool wait, whose callback posts the
dedicated IoRing completion key (`IORING_KEY`) to the port; the engine thread
drains the ring when that key arrives. `FsSync` and
every other kind on such a file go to the pool
([IoRing](quirks.md#windows-ioring)).
Windows RIO serves `Send` and `Recv` on TCP sockets and `SendMsg`, `RecvMsg`
(single payload slice, using driver-registered metadata buffers for
`RIOSendEx`/`RIOReceiveEx`) and connected `Send`/`Recv` on UDP sockets
registered with `register_for_rio`. `Accept` (`AcceptEx`) on a listener
created with `WSA_FLAG_REGISTERED_IO` creates an accepted socket with the
same flag so it can be registered directly with `register_for_rio`.
`Config::rio_queue_depth` configures each socket's per-direction request-queue
depth. Its completion queue posts the dedicated RIO completion key (`RIO_KEY`)
to the port, and the engine thread drains it when that key arrives. Such a
socket refuses ordinary transfers, so
`offer_all` narrows its candidates first: RIO alone for `Send`, `Recv`,
`SendMsg` and `RecvMsg`, the others for `Connect`, `Shutdown`, `SetOption`
and `Bind`, none for anything else. RIO operations hold no reference to the
registration, so cancelling one removes the registration and its last
reference closes the socket, the only way to end a RIO request
([RIO](quirks.md#windows-rio)).
IoRing and RIO run together beside IOCP. Each serves only the descriptors
opted in to it, so their routes never overlap; start and cancel find the
driver by backend. Both `iocp::Driver::poll` and the parked task waiter's
`receive_packet` record `IORING_KEY` and `RIO_KEY` in a coalescing wake mask
without emitting user completions, so each collection drains and re-arms only
the secondary that rang (plus any secondary with unsubmitted or unarmed
in-flight work). [Alertable I/O](coverage.md#alertable-io) (`WinApc`) is a third,
behind `Quirks::ALERTABLE_WAITS`: its completion routines run on the engine
thread and touch only per-slot records, which each collection drains while a
transfer is in flight.
Optional Rayon handles large memory copies ahead of the blocking pool. A failed
environmental probe permits the next route. Reject an impossible
configuration. `active_backends` and `supports` expose the result. The
[coverage matrix](coverage.md) records native, planned, refused and absent
routes and their opt-in tiers.

[Socket I/O](sockets.md) exposes `NetOp` lowering over registered stream
and datagram resources. [System socket creation](sockets.md#remaining-system-socket-families)
uses unfused requests outside Inline. Owned `SystemAddress` values travel
with bind and connect requests through the pool or the Linux ring.
Darwin controller connects bypass the readiness primary. NDRV attachment
is an explicit caller-side setup step before registration.
The lowered requests use ordinary engine routing
and can be submitted directly or added as graph nodes. The optional
[QUIC adapter](quic.md) runs its protocol state machine
over registered UDP messages and an engine timer, or over a fixed peer
with caller-driven packet I/O and deadlines through `quic::Carrier`.
[`quic::Local`](quic.md#local-sockets-and-pipes) binds that peer to a
record or framed byte channel. It retains one input packet and the current
write suffix. The caller owns descriptors, cancellation and I/O buffers.
On Linux and macOS, [VM sockets](quic.md#vm-sockets) select framing by
socket type after the caller establishes the connection.
[IP tunnels](quic.md#ip-carriers) reuse this framing for TCP and record
delivery for SCTP and raw IP. Linux `quic::Sctp` owns its connected
descriptor and performs nonblocking message I/O outside engine dispatch.
`quic::Records` carries QUIC over links with smaller frames through
versioned `quic::Segment`s and a bounded per-peer `quic::Reassembler`.
Retry integrity, stateless reset and address-validation tokens reuse the
shared crypto implementation. TLS and packet protection use rustls with AWS-LC on each supported target.
TCP kTLS remains a separate per-direction socket capability.

`SendMsg` keeps source buffers in the engine slot and a bounded copy of
their descriptors with the readiness request. The driver validates the
UDP socket before arming it. Each `sendmsg` attempt borrows stack-local
address and control records for the duration of the syscall. IOCP
retains the Winsock header, vectors, address and control in the
slot until its completion packet, including after synchronous success.
The [socket catalogue](sockets.md) specifies the available routes.

`RecvMsg` uses the same bounded segment descriptors for writable buffers.
Only verified IPv4 and IPv6 UDP sockets reach `recvmsg`. The readiness
event carries the decoded source and control metadata to the terminal
completion. The control decoder checks each record's length and alignment
against the bytes reported by the kernel. It uses the ABI's control data
offset and alignment for that platform. IOCP decodes the per-slot
header after the terminal packet and bounds control data by the
capacity supplied to Winsock.
On Linux and Windows the control buffer is always supplied so a
coalesced receive keeps its segment-size record; the decoder reports
the batch layout in `ReceivedMessage::segments`. Linux and the supported
BSD and macOS message routes report software receive time in
`ReceivedMessage::timestamp` using the Unix realtime clock. A send packs
its records (segment size, transmit time, packet info) in that order, each
at its aligned control space, into one bounded buffer. See
[socket message controls](sockets.md) for transmit scheduling and clock domains.

io_uring reuses its per-slot address and iovec tables for messages.
Each slot also holds the native header and bounded control storage.
The ring verifies a retained descriptor before staging it and checks
the completion cookie before reading a receive's returned metadata.

For `SendHandles`, the engine slot owns the source descriptors until
terminal completion. Readiness drivers retain the transport separately and
send one marker byte with a bounded `SCM_RIGHTS` record. The kernel creates
copies for the peer. The completion returns the sender's originals.
`SyscallOp::send_handle_range` duplicates a borrowed `HandleSource`
descriptor and returns the checked extent for caller framing.
`RecvHandles` publishes through a caller-owned reusable slot. The readiness driver
drains all delivered control records into owned descriptors and closes
them on truncation before publishing the terminal event. On macOS the
engine declines the receive before any driver sees it unless
`Quirks::RECV_HANDLES_LATE_CLOEXEC` (Q13) is set; the driver then marks each
descriptor close-on-exec after `recvmsg`. io_uring stages
the header, marker and ancillary bytes in the operation slot. It retains
the transport until the terminal CQE and matches the generation before
publishing the output.

Windows IOCP uses a registered, connected `AF_UNIX` stream. The sender
checks the peer PID against the retained process. Ordinary handles are
duplicated as non-inheritable. Winsock provider records require Q14,
which accepts an inheritance window and the risk of stranded copies.
Each slot owns a stable bounded frame across short reads and writes.
A failed send rolls back undisclosed ordinary copies. Partial frames
and outstanding provider copies report an uncertain effect. The
target-bound `WinHandleReceive` vouches for fresh receiver-owned handles
and, with sockets, authentic provider records (T2).

A completion cookie encodes slot and generation. Decode kernel ABI data
through integer layouts and reject unknown discriminants before constructing
typed values. For fixed records in initialized slices, `crate::abi::prefix`
borrows aligned data and copies only on misalignment. It accepts a suffix.
Validate lengths, byte order and field semantics in the owning decoder.
Never manufacture a slice over padding or uninitialized storage.

Reserve io_uring completion space for up to three entries per
single-shot operation plus wakeup polls. Stream bursts require their own
headroom. Probe opcodes before use and retain fixed descriptors or buffers
until their last dependent operation ends.

The process block caches hardware capabilities and owns cross-engine socket
mode accounting, signal state and OS startup state. With the Rayon feature, scope startup initializes or adopts the
process-wide Rayon pool and runs `CpuBound` tasks inside
`rayon::in_place_scope` (using `rayon::join` for chunked copies), borrowing
the result channel sender and wakeup state so every task finishes before
scope return. By default each engine
starts its blocking pool's workers as scoped threads. A block built with
`ProcessControlBlock::with_shared_pool` starts one set of workers, with one
bounded job queue, for every engine on it, when the first such engine
starts, and joins them when it drops. Each job carries its engine's route:
slot states, results channel and wakeup. An engine's `Pool` waits in `Drop`
for every result it has not received, so buffers outlive the job either way.
The shared workers never run work that may wait without bound (Q5, Q11,
`Quirks::POOL_MAY_WAIT`, `Quirks::OFFLOAD_MAY_BLOCK`).

`Engine::scoped_offload` runs a caller's closures in the places each call allows: rayon's
threads while closures hold fewer than all but one of them, else the engine's own workers.
Rayon does not report idle threads, so the `ProcessControlBlock` counts the closures.
`CpuBound` operations are bounded, so they do not use up that limit, but a closure waits for
those queued before it: 70 ms behind 288 copies of 8 MiB on 36 threads (Linux 7.3, x86_64),
against 0.14 ms on an engine's worker. An engine whose own unreaped operations match the
limit therefore takes a free worker of its own first, if the call allows it. It does not see
the load of other engines. A caller's own `rayon::ThreadPool` is not a place, since the
engine's workers already keep closures apart from `CpuBound` and the program's rayon work. An
engine on a rayon thread does not use that place, since its wait may hold the free thread.

Such a closure has no slot, cookie or completion. The engine's own queue has room for as many of
them as the engine has slots, beside a job per slot, so a job still always fits. The scope
admits no more, counts the closures it handed over and waits for that many ends before it
returns. A thread drops the closure, posts its result and only then its end, through a
channel that the closure's way back keeps alive. While the scope waits it drives the
engine, and events stay queued for `reap`. A scope that unwinds, or an engine that cannot
wait, leaves the join to those threads alone.

`Engine::offload` makes one closure an operation, `SyscallOpKind::Offload`, in the same
places and behind the same opt-ins. It takes a slot, and a queued one can be withdrawn
through its slot's state, as a pool job can. Its event goes through the results channel of
the pool or of `CpuBound`, after the closure is dropped. A completion cannot name the
result's type, so the closure puts its result into the `OffloadOutput` that came with the
ticket. It is no `SyscallOp`, so chains, graphs and repeaters cannot hold one. Its borrows
must outlive the engine: `Engine::scope_with` hands its function an `Outside`, whose type
tells the compiler that the caller's data does. Teardown withdraws what is queued and joins
what runs. `task::Driver::offload` is the same as a future.

`Config::local_workers` gives an engine scoped threads of its own beside
them, which take that work. All other pool work goes to an idle shared
worker, else to an idle one of the engine's own, else to the shared queue,
and to the engine's own queue when that is full. Only when neither takes
it is it rejected with `Busy`.

With `Config::elastic_workers` above zero, a submit that finds no idle
worker starts one more of the engine's own, up to that number, before it
queues. This is the one thread and allocation that a submit can cost; it
happens only when a thread is missing, and a refused thread leaves the
queues. An elastic worker ends after `Config::elastic_idle` without work.
Each queue has a `Crew`: its live workers and its unfinished tasks in one
atomic word. A submit counts its task there before it queues it, and a
worker leaves only while workers outnumber tasks, so none is left behind.
Hardware capability probes
record actual support. Protocol offloads also require per-descriptor checks.

`Quirks::COPY_ZERO_COPY_SEND` allows ordinary sends when the native
zero-copy route is unavailable, retaining the original operation and its
completion cookie. `Quirks::COPY_ACROSS_FILESYSTEMS` allows a short,
position-preserving user-space copy after Linux `EXDEV`. The waiting gate
isolates peer work from shared workers, and ring clamping is explicit.
See [these gates](quirks.md#copying-sends-and-peer-dependent-pool-work).

## Ownership and memory

Operation slots own paths, addresses, output buffers, kernel-accessible
memory and descriptor references until completion. A driver that acts after
submission persists the descriptor. `Close` consumes its descriptor, returning
it only when cancellation established that close never started.

`IoBuf<S, St>` separates source and ownership state and tracks both readable
length and an initialised high-water mark (`0 <= len <= initialized <= capacity`).
In-flight buffers stay private. `OpaqueSource` permits backing without a CPU
address and must report its `initially_initialized` prefix, which bounds
`set_len` (uninitialised `Heap` returns `0`; anonymous `SlabSlice`,
committed/mapped `VmSlice`, zeroed `Heap` and memory the CPU never reads
through the buffer return `capacity`). `Heap` backs allocations with a raw `NonNull<MaybeUninit<u8>>` and
length (never `Box`, keeping kernel pointers valid across moves), offers fallible uninitialised
and zero-initialised constructors (`try_new`, `try_zeroed`, `try_aligned`,
`try_aligned_zeroed`, and matching `IoBuf::try_heap*` helpers) plus in-place
`zero_init` / `zero_fill`, and starts uninitialised by default. Create
buffers with the fallible constructors, which return `OutOfMemory` or
`InvalidInput`; the infallible `Heap::new` and `Heap::zeroed` abort on
allocation failure and stay only for callers that accept that. Clippy
(`disallowed-methods` in `clippy.toml`) bans them inside the crate,
tests and examples included. Engine state follows the same rule:
`crate::fallible` creates the crate's own `Vec`, `VecDeque`, `Box` and
`String` values through
`try_reserve_exact` (a `Box<T>` is a reserved one-element boxed array
reinterpreted, since stable Rust has no `Box::try_new`), so a refused
allocation at startup or per operation is `OutOfMemory`. The public
`MetadataBuf`, `AddrBuf`, `HandleBuf` and `task::Driver` constructors are
`try_new`, and Windows `SendHandles` boxes its list with
`op::boxed_handles`. Teardown snapshots running operations into
startup-reserved scratch, so draining never allocates. `OpGraph` holds its
operations in a `Vec` of at most `MAX_NODES`. `submit_graph` allocates what
merged vectored nodes need while it can still give the graph back. A repeater
is boxed at admission and builds each instance in memory it got then, so a
running one allocates nothing. Readiness drivers keep a waiting operation in
place (`Attempt`), since a box would cost an allocation for each datagram that
waits. Left infallible,
for want of a stable fallible form: `Rc::new` and `Arc::new`
(`Box::try_new`, `Rc::try_new` and `Arc::try_new` are unstable at the
declared rust-version). `task::Driver::submit` makes one result cell per
operation; descriptor registration (`register_owned`,
`Parcel::into_registration`) and `KernelAtomicU32::new` one `Arc` per
descriptor or word; `Engine::run`, `task::Driver::block_on` and each
readiness adapter one per call; the rest run at startup or configuration. Also left: the `crossbeam-channel` queues, the `Box<dyn …>`
and `Vec` values that quinn-proto and rustls trait methods return with no
error channel, with the copies they hold (each function carries its own
`#[expect]`), and the
`String` messages that `rustls::Error` and quinn-proto's `ConnectError`
and `TransportError` carry.
`KernelSource` provides a kernel address and protection. `HandleSource`
names an object range by descriptor. Backings own kernel-visible resources
until terminal completion, and shared mappings grant CPU access only under
the applicable T2 obligation. Physical contiguity, requested NUMA placement
and pin admission are properties of the backing. See [buffer allocation](buffer-allocation.md#backings)
for the platform catalogue and memory registration contracts.
Outbound operations read only `0..len` (always within
`0..initialized`); inbound operations may write into uninitialised bytes up to
`capacity` and advance `initialized` on terminal completion (`complete_with_len`),
while failed or cancelled unread completions reset `len` without advancing
`initialized`. CPU reads (`as_slice`, `initialized_slice`) require initialised
memory with no concurrent writer; CPU writes expose writable `MaybeUninit<u8>`
slices (`capacity_mut`, `spare_capacity_mut`) alongside safe writers (`fill_from`,
`put_slice`, `zero_init`, `zero_fill`) and `unsafe` prefix-advancement methods
(`assume_init_to`, `advance_mut`). Pass kernel-only ranges as raw addresses and
never form `&[u8]`/`&mut [u8]` over uninitialised bytes. Buffer sets use a closed
enum-like type list that preserves `len` and `initialized` across `widen`/`narrow`.
Fixed-buffer registration and fixed-file indices are internal lowerings.
[Handoff buffer allocation](buffer-allocation.md#handoff-pool) covers the engine's
intermediate buffers and their reuse.

A slab owns its allocation and free-list metadata. A `Reservation<A>` owns
address space and tracks the mapping state of each granule. Operations on a
registered range reserve the granules before submission and settle them on
completion. Align commit, decommit and advice to the affected granules.
Windows `WillNeed` is a pool prefetch hint. It leaves bytes and access intact. Restrict
CPU views according to the reservation's access type and backing. Mapping an
arbitrary file for CPU access requires the caller's unsafe `Vouch` guarantee.
Keep pinning, failed replacement and neighbouring-page effects explicit in
the [VM quirks](quirks.md).

A held slice or pending change excludes another change to the same granules.
Commit populates by default. On Linux, validate a file mapping at a temporary
address before moving it onto the reservation. After a failed move, establish
whether the original reservation survived or reserve again without replacing
another mapping. Poison granules whose ownership remains uncertain and
exclude them from reuse or release. On kqueue systems, fixed replacement
for decommit requires the [Q15 opt-in](quirks.md#q15-fixed-decommit-may-lose-its-granules).
Mapping and unmapping regular files in `KernelOnly` reservations on kqueue
systems use fixed replacement under [Q7](quirks.md#q7-file-map-or-unmap-may-lose-granules).

Linux `vm::sparse::CpuMemory` reserves whole granules and backs bound
spans with a private size-sealed memfd. Its host path accesses shared
mappings and its second path uses positional file I/O. Both paths use CPU
memory. A bind starts logically uninitialized; only a whole-span write
initializes it. Host writes require `Flush` before device reads, and
device writes require `Invalidate` before host reads. Unbinding requires
a clean or uninitialized span and punches its backing-file blocks.

`CpuMemory::submit` stages an exclusive `Pending` transaction of at most
`u32::MAX` bytes. It retains
the entire span and any buffer until `complete`, `cancel` or drop.
`complete` executes the native calls synchronously. Cancellation before
execution restores the previous state. Partial or uncertain native
results poison the span; an uncertain mapping also preserves the address
space from release. Hardware sparse bindings, DMA visibility and
asynchronous device completions require a native device fixture (#161).

Registered resources carry an engine brand, a generation and a sealed kind
(seekable, sequential, datagram, listener or directory). Registration records
capabilities, offset semantics and any blocking-mode change. The final
registration restores the original mode when required. Tickets and VM IDs
also carry the brand. A parcel moves a registered descriptor, a portable
unsubmitted operation, or both. An operation bundle moves one registration.
A pair moves two distinct registrations. io_uring can clear two fixed slots.
If a later update fails, each cleared registration keeps its ID and uses its
ordinary descriptor. Readiness adoption counts both claims, then can change
flags on two sockets. If the second change fails, the first is undone; a
failed undo leaves its claim with the refused parcel. Duplicate descriptors
share a flag change where the kernel exposes an exact socket identity. IOCP pair
handoff associates or dissociates both handles. If the second association
fails, the first is dissociated; if that fails, the refused handle stays
bound to this port and no IOCP engine can adopt it. If the second
dissociation fails, the first is re-associated or else stays on the pool
route. Detach refusal returns
the operation and preserves both registrations. Adoption refusal returns
the complete parcel. Success registers the
descriptors and rebinds the operation for the caller to submit. A detached
descriptor retains its mode claim until adoption or drop. Cross-process
descriptor passing has separate ownership and transport requirements. See
[sockets](sockets.md).

## Transfers and platform operations

`Transfer` names two endpoints and a maximum length. Registered descriptor
kinds determine offsets. Use read/write, socket send/receive, file-range copy
or pipe splice where the endpoint pair and backend permit. Otherwise a
descriptor pair can lease a bounded handoff buffer for a read followed by a
write. Hold both ends through the second step. Report unwritten bytes consumed
from a sequential source. Buffer-to-buffer copies validate CPU access on both
ends and the full requested length. Inline copies up to 4 KiB. Larger copies
use Rayon when active or the blocking pool. Both buffers return to the caller.

Direct I/O validates address, file offset, length and transfer limits using
`DirectAlign`. Vectored requests and messages take an `IoBufs`, a list of up to
`MAX_IOV` buffers. It holds one buffer in place and allocates from the second,
so that an operation without a list does not carry room for sixteen buffers,
and a datagram in one buffer allocates nothing. The list comes back with the
completion, and `reset` keeps its memory. Fixed
vectors require compatible pinned storage. Windows scatter/gather uses the
system's page-list constraints. Mechanism-specific operations such as
`SendZeroCopy`, `RecvZeroCopy`, `Splice` and `Tee` can only use their named
mechanism. `RecvZeroCopy` models current kernel RX zero-copy primitives
(`RecvZeroCopyMode`: Linux `io_uring` `IORING_OP_RECV_ZC` / `IORING_REGISTER_ZCRX_IFQ`,
Linux `MSG_SOCK_DEVMEM`, legacy `TCP_ZEROCOPY_RECEIVE`, and Windows `WinRio`)
and rejects with `Unsupported` intact until an engine driver implements a
verified kernel primitive.

Apple and BSD use kqueue for readiness and the blocking pool for filesystem
work, apart from the kernel AIO secondary above (on NetBSD only after a
signal claim). OpenBSD and DragonFly have no usable AIO and keep file I/O
on the pool ([coverage](coverage.md#kqueue)). NetBSD and OpenBSD wake the kqueue
through `libc` `EVFILT_USER` and cannot identify internet sockets, so a
blocking one is refused at registration. On macOS, the deployment target must support per-send `MSG_NOSIGNAL`
(macOS 11 or later). The socket's `SO_NOSIGPIPE` and process disposition stay
under caller control. Nonblocking datagram transfers use the caller's length,
independent of kqueue's readiness byte estimate. FreeBSD blocking pipe writes
are capped at 512 bytes to avoid waiting for a reader in the direct-write path.

illumos and Solaris use event ports for readiness and the blocking pool for
filesystem work. A `PORT_SOURCE_FD` association is one-shot: the port removes it
when it delivers the event, and a transfer that would still block associates
again. The port reports no byte count, and `read(2)` and `write(2)` take no
per-call non-blocking flag, so the driver takes only transfers that cannot
block: reads and writes on descriptors already non-blocking, socket `Recv` and
`Send` (`MSG_DONTWAIT`, `MSG_NOSIGNAL`), datagram `SendMsg` and `RecvMsg`
(`MSG_DONTWAIT`), and `Accept` and `Connect` on sockets
that registration made non-blocking (Q8). A blocking pipe or terminal goes to
the pool. Each association carries the whole completion cookie, so an event for
an ended operation finds no slot with its generation; cancellation dissociates,
which also drops an event the port already queued. Wakeups are `port_send` user
events, and timers bound `port_getn`. `/dev/poll` is a primary of its
own; see [coverage](coverage.md#devpoll).

Redox uses `/scheme/event` as a readiness primary for nonblocking pipes,
connected stream sockets and IPv4 UDP messages, with the blocking pool for regular files and
namespace operations. Each operation registers its own descriptor duplicate
and a generation-tagged cookie. The driver unregisters at terminal completion;
queued events cannot complete a reused slot. A nonblocking pipe carries remote
and pool wakeups, and the event queue's relative millisecond timeout bounds
the wait to the next timer. The queue fd also drives task readiness.
Scalar reads and writes pass raw addresses directly to the kernel and the
readiness path forces per-call nonblocking mode. Relibc supplies directory-relative
namespace operations. Direct I/O and locks are unavailable, and vectored
transfers run on the pool only.

The readiness drivers try an operation on a registered socket before they wait, if
the call cannot block and no earlier operation waits in the same direction. This
covers `Recv`, `Send`, `SendMsg` and `RecvMsg`, and `Accept` on a nonblocking
listener. If the socket is not ready, the operation waits on the engine's own
descriptor. epoll and kqueue then keep watching the socket and report each change
(`EPOLLET`, `EV_CLEAR`), so later operations register nothing. The next one tries
first, so it also finds what arrived while none waited. The watch ends when the
descriptor leaves the engine. kqueue also ends the watch of a direction whose change
no operation waits for. On both, every other
operation waits on a duplicate of its own: a further one in the same direction, one
on a descriptor that is not registered or is no socket, `Connect` and `PollReady`.
Event ports, `/dev/poll` and `poll` register each wait, one at a time on the
engine's descriptor and the others on duplicates.
io_uring uses none of this.

`WatchVnode` registers a one-shot `EVFILT_VNODE` on a duplicate of its target,
so each watch has its own kqueue key and two watches on one file never replace
each other. It completes with the requested events seen, plus `REVOKE`. This
route runs on macOS and FreeBSD. See [vnode watches](quirks.md#vnode-watches).

`PollReady` reports readiness and moves nothing. The readiness drivers run it
like a transfer whose attempt is a `poll(2)` that does not wait. io_uring uses
`IORING_OP_POLL_ADD`. IOCP registers the socket once per wait and completes
when the registration is gone. `FenceWait` waits the same way, then reads the
`sync_file`'s status, so failed GPU work fails the operation
([readiness and fences](quirks.md#readiness-and-fences)).

Apple `FsSync` requests `F_FULLFSYNC`, including data-only sync. A failed
flush has uncertain effect. Windows runs `FlushFileBuffers` on a pool worker
for both sync modes: the flush is synchronous and takes no completion
context, so the completion port has no route for it. Windows also closes owned disk handles on that pool.
A refused close keeps the input intact, and a failed native close returns
the open handle in `Done::Close`. Kqueue targets obtain basic metadata through
`fstatat`, or `fstat` for an empty path naming the descriptor. Linux `Statx`
decodes only fields marked valid by the kernel.

**Fallocate.** Linux io_uring and the pool support `Reserve`, `ReserveKeepSize`,
`PunchHole` and `ZeroRange`. Apple supports `PunchHole` through `F_PUNCHHOLE`.
FreeBSD accepts `Reserve` on writable regular files through the blocking
pool with `Quirks::RESERVE_MAY_ALLOCATE_AT_SIZE_LIMIT`. The worker retains the
descriptor and calls `posix_fallocate` through rustix. Success completes with
`Completed(0)`. Without the opt-in or for the other modes, FreeBSD returns
`Unsupported` at submission. A range ending beyond `i64::MAX` is rejected
before submission. Filesystem errors preserve the OS code and may reflect
partial allocation. See [FreeBSD reservation limits](quirks.md#file-size).

Setup on objects the engine creates uses typed portable, family-specific and
OS-specific options. Applying setup to an accepted socket precedes completion.
Close it on setup failure. On Linux, Windows, FreeBSD, DragonFly and Apple
systems, configured TCP connect checks the registered socket before connecting
and applies options before completion. If setup fails, the socket stays
connected and the result is uncertain. Descriptor configuration outside engine
ownership belongs to the caller. See [setup options](options.md) and
[sockets](sockets.md).

On Linux, `Engine::register_reuseport_listener` publishes a caller-chosen
shard as the last fallible registration step. Socket-array membership is part
of the socket's routing configuration and follows the socket through
unregister and transfer until its final close. The driver uses the ordinary
descriptor to avoid a fallible fixed-file update after publication. With a
load map, the listener's registration owns the shard's mapped counter slot.
`Engine::register_connection` links a connection's registration to the
listener's slot and generation, and the count follows those registrations
(`RegisteredFile::load`). Dropping the listener's record publishes 0 before
the slot is unmapped.

## Signals and name lookups

Block signals before workers start so the intended backend can receive them.
Linux uses signalfd. A kqueue notification still requires consuming the pending
signal. Windows console events use the shared process block and a registered
handler. Signal coalescing and which events reach the default handler depend
on platform policy. The Unix pool can run blocking name resolution only with
the relevant opt-in. IOCP uses asynchronous Winsock lookup and posts the
result to its completion port. Cancellation marks a pending result for discard
and retains the lookup until the packet arrives. See [signal and lookup quirks](quirks.md).

On Windows, `RawIoctl` currently covers `FSCTL_GET_COMPRESSION` through
`SyscallOp::DeviceIoControl` and IOCP. The unsafe constructor ties its
driver contract to the target and output. A registered overlapped disk
handle must post completion packets even on immediate success. IOCP holds
the handle, output and `OVERLAPPED` until terminal completion, including
after a cancel request. See [raw controls](options.md#raw-controls).

## Processes, pipes and locks

`Pipe` creates two owned endpoints, close-on-exec (non-inheritable) unless
`PipeSetup` asks otherwise. `Inline` runs it; without `Inline`, io_uring
(`IORING_OP_PIPE`, Linux 6.16) or the pool does. The io_uring driver owns
the pair the kernel stored from the completion entry on, so a cancelled or
abandoned `Pipe` closes both ends. A kernel chain does not take a `Pipe`. `WaitChild` takes the `ChildHandle` for the
flight and returns it in `Done::WaitChild`. `WaitMode::Observe` waits
without reaping, so a later wait or reap still works. `WaitMode::Reap`
reaps once, and a later wait on that handle is refused. On Linux the
handle holds a pidfd opened at adoption, so PID reuse cannot redirect a
wait. io_uring waits with `IORING_OP_WAITID`, epoll polls the pidfd,
kqueue uses `EVFILT_PROC` with `NOTE_EXIT`, and IOCP uses a registered
wait on the process handle. kqueue reports the end shortly before the
kernel lets the parent reap the child, so the driver waits for that last
step of the exit on the engine thread. `FutexWait` and `FutexWake` act on a
heap-pinned `FutexWord`. A wait runs on io_uring, or on an engine-local pool
worker behind `Quirks::POOL_MAY_WAIT`; the engine keeps a clone until terminal
completion, so the address outlives a cancelled wait. Outside Linux the word
carries its own list of waiters ([futex words](quirks.md#futex-words)). Wakers
store with `Release` and waiters load with `Acquire` after completion.

`Spawn` starts the program of a `ChildCommand` on the blocking pool; no
system starts one asynchronously. The engine owns the command (program
path, arguments, environment, directory and standard handles) until the
terminal completion, and `Done::Spawn` returns it with a `ChildHandle` for
`WaitChild`. The child gets duplicates of the named standard handles, the
null device for each one not named, and no other descriptor. On Unix its
signals have their default action and none is blocked. `PATH` is never
searched, and a relative program is refused with `InvalidInput` when the
command names a directory.

| System | Route | Handle |
|---|---|---|
| Linux 5.9 and later | `clone(2)` with `CLONE_VM`, `CLONE_VFORK` and `CLONE_PIDFD` | pidfd, made with the child |
| Linux, with a control group | `clone3(2)` with `CLONE_INTO_CGROUP` and `CLONE_PIDFD` | as above |
| FreeBSD | `pdfork(2)` | process descriptor, made with the child |
| NetBSD, OpenBSD, DragonFly, illumos, Solaris | `fork(2)` | PID |
| macOS | `posix_spawn(2)` with `POSIX_SPAWN_CLOEXEC_DEFAULT` | PID |
| Windows | `CreateProcessW` with `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` | process handle |
| Redox | none: `Unsupported` | – |

Without a control group, the Linux child shares this process's memory until it runs the program,
as in the C libraries' `posix_spawn`, so nothing is copied or
write-protected however much memory the engines hold. It has its own
stack, and the worker is suspended with every signal blocked. `posix_spawn`
itself is not used there: glibc can return a pidfd only since 2.39 and
musl cannot, and `pidfd_open` on the returned PID names another process if
the program ignores `SIGCHLD`. Forked children make only
async-signal-safe calls and report a failure through a close-on-exec pipe.

Success means the program is running. Any failure before that, `execve`
included, is the operation's one error, with the child reaped. A cancel
before a worker takes the operation starts nothing; after that it has no
effect, so a child that started is handed over. A completion nobody can
take kills and reaps the child: the engine drops with it undelivered, or
the operation's future is gone. If the engine's drain itself fails, it
leaks the command and the child runs on.

The caller must reap. Dropping a `ChildHandle` leaves the child running,
and it stays a zombie once it ends, until this process ends (FreeBSD hands
a child from `Spawn` to init instead). Charon never changes `SIGCHLD`. If the program ignores
it, the kernel reaps children itself and waits end with `ECHILD`; where the
handle is only a PID, a signal could then reach another process. The same
holds if other code waits for any child. `ChildHandle::kill` and, on Linux
and kqueue systems, `ChildHandle::signal` go through the pidfd, process
descriptor or process handle where there is one, and are refused after a
reap. A running `WaitChild` owns the handle: cancel it to get the handle
back before signalling.

`LockFile` and `UnlockFile` take each system's own lock. Unix locks that
fail at once run inline: `flock(2)` for the whole file, and Linux open
file description locks for byte ranges. IOCP issues `LockFileEx`, which
can wait without a thread and is cancellable. `UnlockFileEx` never waits;
it runs on `Inline`, or at once in the IOCP driver on a registered handle. `PipeConnect` issues `ConnectNamedPipe` on
a registered server end. A client that connected first completes it at
once. `PipeDisconnect` runs `DisconnectNamedPipe` the same way as `UnlockFileEx`. A disconnected
instance takes no client until the next `PipeConnect`. See
[file locks](quirks.md#file-locks) for how lock semantics differ.

A registered handle may already have `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`
set, which no call can clear. Such a handle gets no packet when a lock,
pipe connect, read or write succeeds at once. After such a success the
IOCP driver asks the file (`NtQueryInformationFile`) and completes the
operation itself, with the byte count the `OVERLAPPED` holds. If the
query fails, the driver waits for the packet, since completing early
would let a late packet end whatever reuses the slot. `WatchVnode`
refuses such a handle (`Unsupported`), because the driver decodes change
records only from a packet.

`SerialControl` runs on `Inline` on Unix and never waits for the line:
`Configure` (`tcsetattr` with `TCSANOW` in raw mode), `Discard`
(`tcflush`) and `Access` (`TIOCEXCL`, `TIOCNXCL`). `Configure` reads the
settings back after `tcsetattr`, which succeeds when any change applied;
on a mismatch it restores the saved settings and fails with
`Unsupported`, or with an uncertain effect if the restore fails. Terminal
bytes move through `Read` and `Write` on io_uring, epoll or kqueue; the
pool accepts terminal transfers only with `Quirks::POOL_MAY_WAIT` and
engine-local workers (P8). Windows communication ports take the same
controls through `SetCommState` and move bytes on the completion port.
`SerialDrain` (`tcdrain`, `FlushFileBuffers` on Windows) waits on an engine-local pool worker behind
`Quirks::POOL_MAY_WAIT`. `SerialWait` waits for line events: every kind on the completion
port (`WaitCommEvent`), and changes of the modem lines on a Linux pool worker
(`TIOCMIWAIT`) behind the same quirk. See [serial devices](quirks.md#serial-devices).

`I2cControl` drives a Linux I²C adapter (`/dev/i2c-N`). `Functions`
(`I2C_FUNCS`) and `Select` (`I2C_SLAVE`) never touch the bus and run on
`Inline`. `Select` fails with `EBUSY` while a kernel client holds the
address, and charon never uses `I2C_SLAVE_FORCE`. The selected address is
descriptor state, so a caller selects only while no transaction on that
descriptor is in flight. `Smbus` (`I2C_SMBUS`: quick, byte, byte data and
word data) waits on the bus, so it runs on the pool. It waits for the bus
lock while another transfer holds it, then for the bus driver's own
transfer. The core's `adapter->timeout` bounds only retries after
`EAGAIN` (`__i2c_smbus_xfer` in `drivers/i2c/i2c-core-smbus.c`); each bus
driver bounds its own transfer. Both waits end when the hardware answers
or the driver gives up, so it is terminating work (P8). A running transaction cannot be cancelled. A read's byte or word is
the outcome's count. A failed transaction may have reached the device, so
its effect is uncertain. Planned: combined messages (`I2C_RDWR`) with
explicit repeated starts, validated 7- and 10-bit addresses
(`I2C_FUNC_10BIT_ADDR`) and reported partial completion; SMBus block and
I²C-block transfers; packet error checking (`I2C_PEC`); and the FreeBSD
`iic(4)` `I2CRDWR` route. Each is probed separately and needs an adapter
with `I2C_FUNC_I2C` and a controlled device to observe NACK, arbitration
loss, timeouts and adapter removal; the local `i2c-stub` reports SMBus
functions only.

## Graphs and streams

A branded builder produces a bounded DAG. Separate its topological shape from
operands. Sealed ports describe handoff types. Admission reserves slots and
handoff buffers before any node starts. Start a node only after successful
predecessors, except where a verified kernel link enforces the same condition. No link
follows a `FenceWait`, whose failure the kernel cannot see. The kernel does not find a linked
operation that has not started, so the io_uring driver repeats its cancellation once the operation
before it has ended, until the kernel finds it or it ends.
Failed or cancelled nodes end their descendants. Release a buffer only when
no holder can run. The planner uses actual engine capabilities and descriptor
properties for copy/splice fusion and compatible vectored chains. Map fused
byte counts and outcomes back to each original node. Preserve Inline priority
and split io_uring links at the supported chain length.

One node of an operation graph can produce a descriptor for other nodes. Submission
refuses a second such node, and a descriptor that no node uses, with `InvalidInput`.

| Producer | Users |
|---|---|
| `OpBuilder::open_seekable` (existing file, read-only), `open_seekable_for` (any `FileAccess` and `Disposition`), both with cached access | `read_opened`, `write_opened` |
| `accept_sequential` | `recv_accepted`, `send_accepted` |
| `create_socket` | `connect_created`, whose result `recv_accepted` and `send_accepted` take |
| `create_pipe` | `read_piped` and `write_piped`, at least one of each |

Users of one descriptor run at the same time unless `after` orders them. The graph owns
the descriptor and closes it once every user has ended. Each end of a pipe closes on its
own, so a reader sees the end of the data after the last writer. The producer's completion
leaves its descriptor field empty. A failed or cancelled producer cancels its users and
returns their buffers. If every user ends before the producer, the descriptor closes when
the producer completes. A user enters a backend only after the producer's completion
reaches userspace.

Windows refuses graphs with a socket or a pipe with `Unsupported`, because the descriptor is
not registered with the completion port. An engine with only the blocking pool refuses
`create_socket` with `connect_created`, and refuses a pipe unless
`Quirks::POOL_MAY_WAIT` is set.

Accept and receive streams keep a slot until the terminal event. io_uring uses
multishot requests and provided buffer rings where supported. Other supported
routes re-arm single-shot requests. Return each receive buffer to its ring or
pool only after its token drops. A zero-byte message can be an empty item.
For stream and sequenced-packet sockets it ends the receive stream. Reserve
completion headroom for other work. Single-shot waits and stream waits have
separate event APIs. `Engine::wait_event` waits for both and for a `Remote`.

A repeated graph claims its source stream and reserves enough slots and graph
records for its bounded in-flight lanes. Preserve item order at each shared
sink. Keep gated sends out of kernel links that could start them early. Stop
and drain active lanes before delivering the terminal event.

## Crypto, compression, checksums and direction-specific kTLS

Three additive Cargo features (all off by default) provide in-memory CPU and
SIMD buffer transforms executed `Inline` up to per-kind byte thresholds and
dispatched to `CpuBound` (`rayon` feature) or `BlockingPool` above them:

- `compression` (`charon::compression`): pure-Rust lossless compression and
  decompression (`Compress`, `Decompress`) across Zstandard (`ruzstd`), LZ4
  block and frame (`lz4_flex`), Deflate/Gzip/Zlib (`flate2` / `miniz_oxide`),
  and Brotli (`brotli`). `DecompressionConfig` enforces hard output limits
  (`max_output_len`), expansion-ratio caps (`max_expansion_ratio`), window-log
  bounds (`max_window_log`), and trailing-byte rejection against bombs
  (`ErrorKind::LimitReached`).
- `checksum` (`charon::checksum`): non-cryptographic buffer checksums
  (`Checksum`) for IEEE CRC-32, Castagnoli CRC-32C, Adler-32, xxHash64, and
  XXH3-64 (`ChecksumAlgorithm`).
- `crypto` (`charon::crypto`): audited pure-Rust cryptographic operations:
  - Fixed hashes and XOFs (`Hash`): SHA-2 (`Sha256`, `Sha384`, `Sha512`),
    BLAKE3 (`Blake3`, `Blake3Xof`), BLAKE2 (`Blake2b512`, `Blake2b256`,
    `Blake2s256`), and SHA-3/SHAKE (`Sha3_256`, `Sha3_384`, `Sha3_512`,
    `Shake128`, `Shake256`).
  - Authenticated encryption (`AeadSeal`, `AeadOpen`): `Aes128Gcm`, `Aes256Gcm`,
    `ChaCha20Poly1305`, `XChaCha20Poly1305` (24-byte `AeadNonce`),
    `Aes128GcmSiv`, and `Aes256GcmSiv`.
  - Message authentication & KDFs (`Mac`, `Kdf`): HMAC-SHA2/SHA3, keyed BLAKE3,
    keyed BLAKE2b/2s (`MacKey`/`MacTag` with `subtle` constant-time equality);
    HKDF-SHA256/384/512 and BLAKE3 `derive_key` (`KdfKey`/`KdfParams`).
  - Asymmetric signatures, key exchange & HPKE (`Sign`, `Verify`, `KeyExchange`,
    `AsymmetricSeal`, `AsymmetricOpen`): Ed25519 strict verification, ECDSA
    P-256/P-384 (including cross-digest verify), RSA-PSS and RSA-PKCS#1 v1.5
    verification (>= 2048-bit modulus), X25519 (rejecting non-contributory
    inputs), ECDH P-256/P-384, ML-KEM-768, and RFC 9180 HPKE Base mode.
  - Graph-level TLS 1.3 record routes (`OpBuilder::tls_encrypt_buf`,
    `OpBuilder::tls_encrypt_handoff`, `OpBuilder::tls_decrypt`).

Secret key material is owned in `AeadKey`, `TlsTrafficKey`, `MacKey`, `KdfKey`,
`SigningKey`, `KeyExchangeSecret`, and `HpkePrivateKey`, never `Copy` or
`Clone`, shared across operations via `Arc`, redacted in `Debug`, and wiped on
drop with `zeroize`. Inline thresholds: `INLINE_AEAD_MAX` (4 KiB),
`INLINE_HASH_MAX` (1 KiB), `INLINE_COMPRESS_MAX` (2 KiB),
`INLINE_DECOMPRESS_MAX` (4 KiB), `INLINE_CHECKSUM_MAX` (16 KiB),
`INLINE_MAC_MAX` (1 KiB), `INLINE_KDF_MAX` (1 KiB); public-key/KEM/HPKE
transforms run `Inline` only on empty inputs and offload otherwise.

`OpBuilder` exposes `compress`, `decompress`, `checksum`, `hash`, `mac_handoff`,
`sign_handoff`, `aead_seal_handoff`, `aead_open_handoff`,
`asymmetric_seal_handoff`, and `asymmetric_open_handoff` over `BufferPort`
handoffs (`GraphOp::Transform`). When consecutive transform nodes satisfy the
linear single-consumer handoff rules (`compress -> hash`, `compress -> checksum`,
`compress -> mac_handoff`, etc.), the graph planner fuses them into
`PlannedOp::FusedTransform` (`NodeOp::FusedCpuTransform`) to run back-to-back in
one dispatch.

Authentication and verification failures return `ErrorKind::InvalidData` with
`FailureEffect::NoEffect`, wipe any touched output, handoff, or private scratch
buffer, leave the caller's plaintext buffer empty (`len == 0`) and preserve TLS
sequence state. Sequence exhaustion fails with `ErrorKind::LimitReached` before
nonce reuse or network writes.

On Linux and FreeBSD, descriptor registration probes TX and RX kTLS state
independently (`RegisteredFile::tls: KernelTls`, exposed by
`Engine::descriptor_tls`), and `Engine::enable_ktls` installs one direction at
a time when no operation is in flight on the socket (supporting the TLS 1.3
ciphers `Aes128Gcm`, `Aes256Gcm`, and `ChaCha20Poly1305`, and rejecting
`XChaCha20Poly1305`, `Aes128GcmSiv`, and `Aes256GcmSiv` with `InvalidInput`).
During `submit_graph`, `AeadEncrypt -> SendSequential` lowers to `FusedTlsSend`
(`sendmsg` with `TLS_SET_RECORD_TYPE`) only when the descriptor has TX kTLS, and
`RecvSequential -> AeadDecrypt` lowers to `FusedTlsRecv` (`recvmsg` decoding
`TLS_GET_RECORD_TYPE` on Linux or `struct tls_get_record` on FreeBSD) only
when the descriptor has RX kTLS. Either direction falls back independently to
the software AEAD route without altering graph ticket ownership or outcomes.
Zero-copy TX and pipe-splice optimizations (`SendZeroCopy`, `SendMsgZeroCopy`,
and pipe-to-socket TX `Splice`) stay TX-only: RX kTLS descriptors never lower
to RX `Splice`, keeping non-application-data records on `FusedTlsRecv`.

Measured on Linux 7.3.5 x86_64 (baseline CPU, `--release --features crypto,rayon`,
16-op batches over 64 rounds via `measure_crypto_dispatch_thresholds`): AEAD
and TLS 1.3 records stay `Inline` up to `INLINE_AEAD_MAX` (4 KiB, ~0.2–3.5 µs/op)
and offload at 8 KiB+ where `CpuBound`/`BlockingPool` overtakes dispatch cost;
SHA-2 crosses over above `INLINE_HASH_MAX` (1 KiB, 2.2x–5.0x speedup on
`CpuBound` at 2–64 KiB). Live Linux kTLS (`tls` ULP) is verified across all
three TLS 1.3 ciphers (`Aes128Gcm`, `Aes256Gcm`, `ChaCha20Poly1305`),
independent TX/RX offload and fallback, and kernel RX `EBADMSG` -> `InvalidData`
normalization; FreeBSD kTLS socket options (`TCP_TXTLS_ENABLE`,
`TCP_RXTLS_ENABLE`, `TLS_GET_RECORD`) are cross-checked against FreeBSD 15.1
headers pending a native FreeBSD run.

## Layers and verification

The engine owns submission, cancellation, completion and teardown.
`task::Driver::submit` starts work eagerly. The operation future observes its
own result after the engine frees its slot, so a completed future can be
polled after the slot has been reused. Dropping an unfinished future requests
cancellation, with the engine retaining kernel-visible resources until
terminal completion.

`Driver::readiness` attaches one registration across all clones of a driver.
The owner first drains completions and registers the executor's waker, then
arms one native wait. At the next poll it takes the wait result before
draining again. A new submission or cancellation interrupts an armed wait
so the owner can collect immediate events and recalculate deadlines. During
registration, use `Readiness::poll_turn` for reactor integration or
`Readiness::run` to drive a local future. Both poll without waiting for the
kernel. `Driver::turn` and `Driver::block_on` return `Busy` while the
registration owns the wait.

Each registration uses one scoped helper thread (bounded by the engine
scope and joined on drop) and one result slot. On Unix the
helper observes readiness on a duplicated descriptor. On Windows it can
dequeue one IOCP packet and stage its key, slot address and byte count for
validation and processing by the owner. The engine interrupts and joins the
helper at release or scope teardown, then accounts for any staged packet.
Construct and release the registration outside the executor's poll loop.
See [native wait sources](coverage.md#executor-readiness).

The `tokio` feature exposes `Driver::block_on_tokio` with a caller-supplied
runtime. `Driver::block_on_async_io` uses the `async-io` feature.
`Readiness::run` also works inside an existing Tokio or Smol local executor.
The driver and operation futures stay on the engine owner thread.

`task::EngineThread` runs an engine on a thread of its own for tasks that are
`Send` or `'static`. Its `Handle` sends the closure of one operation to that
thread, which builds and submits it there, and the result wakes the future
through its ordinary waker. A handle admits as many operations as the engine
has room for and declines more with `Busy`. A place is free again once the
operation has ended and its result was taken or its future dropped. `Descriptor`
counts the users of a registered descriptor, and the engine unregisters and
closes it after the last one. Dropping a future asks for cancellation. Dropping
the `EngineThread` cancels everything, blocks until it has ended and leaves the
results to their futures. If a wait fails or a closure panics, every future ends
with an error and no buffer.

On Unix `task::drive_on_tokio` and `task::drive_on_async_io` run the engine in the
task that awaits them, for the length of one future, and give that future the same
`Handle`. The task waits on the descriptor of the primary backend in the reactor of
the executor. It forgets the readiness before it drains the engine, so an event
between the two is reported again. Tokio reports only changes, so its task also looks at
the descriptor once after each report, in case the engine left events in the kernel. A request wakes the task through its waker and
needs no system call. `poll`, `/dev/poll` and an engine with only the pool have no
such descriptor and are refused. Windows does not have these functions, since a
completion port is not something that a reactor can wait on.

This saves two changes of thread per operation. On Linux that halves the time of a lone
round trip and changes little with many. On macOS a lone round trip takes twice as long as
with a thread, so `EngineThread` is the better choice there. One byte sent over loopback TCP and
echoed, all tasks on one thread, release build, median of five runs on Linux and best of three on
macOS, in µs per round trip (`round_trips` in `tests/runtimes`):

| System | Connections | Tokio's own sockets | Engine alone | `EngineThread` | `drive_on_tokio` |
| --- | --- | --- | --- | --- | --- |
| Linux 7.3 x86_64, io_uring | 1 | 6.7 | 9.4 | 28.6 | 12.9 |
| Linux 7.3 x86_64, io_uring | 64 | 6.1 | 7.2 | 9.8 | 9.0 |
| macOS 27.3 ARM64, kqueue | 1 | 14.4 | 14.4 | 28.6 | 60.4 |
| macOS 27.3 ARM64, kqueue | 64 | 4.4 | 4.5 | 7.6 | 6.6 |

A lone loopback round trip on macOS depends on how soon the next call follows a send: a pause of
some ten spin hints before each submission lowers 14.4 µs to 11.4. The engine makes no such pause.

`task::fs`, `task::net`, `task::process` and `task::time` have typed objects on a
`Handle`. Each method is one operation, which starts with the call, except where
several system calls belong together: a connect creates, registers and connects a
socket, and an accept registers the connection. The place for a new descriptor is
reserved before the operation that creates it, so a full table refuses an accept
and does not close an accepted connection. A `Failure` has the outcome of the
operation, with its effect, and the buffer. Only the end of the engine loses a
buffer.

A dropped one-shot future can lose what its operation has already taken from a
socket or pipe. The streams (`Chunks`, `Incoming`, `Datagrams`, `Interval`) and
`Child::wait` own their operation between two polls, so an abandoned `next` or
`wait` loses nothing. They repeat single operations. Multishot streams of the
engine are not used.

`task::io::Buffered` has `AsyncRead`, `AsyncBufRead` and `AsyncWrite` of
`futures-io` (feature `futures`) and of Tokio (feature `tokio`). Those traits
borrow the buffer of the caller for one poll only, so it copies through a buffer
of its own in each direction. It reads ahead and reports the error of a write with
the next write, flush or shutdown. With `futures` the streams also implement
`futures_core::Stream`.

Prove pure state transitions and arithmetic with Kani. Exercise kernel claims
with native tests and distinguish execution from cross-target type checking.
Use loom for concurrent state and Miri for Rust-side memory safety. See
[verification](verification.md) for the proof inventory and commands.

The illumos and Solaris builds use the blocking pool for regular-file I/O.
Solaris declines positioned vectored file transfers at admission to support
releases without those libc entry points.

### The C library

On Linux rustix issues system calls without the C library. That skips the check for
thread cancellation and `errno`, and loses no shortcut that the engine needs:

| What the C library does | Here |
| --- | --- |
| Reads the clock through the vDSO | `std::time::Instant` calls the C library |
| Reads random bytes through the vDSO (glibc 2.41, Linux 6.11) | The `getrandom` crate calls the C library |
| Picks `memcpy` and `memset` for the processor | Rust's copies call the C library |
| Keeps the page size | rustix keeps it too |
| Starts a child without copying the address space | `Spawn` does the same ([processes](#processes-pipes-and-locks)) |
| Reads `/etc/resolv.conf` and the name service modules | The pool calls `getaddrinfo` |
| Buffers streams (`stdio`) | Not used: the caller owns the buffers |

The other Unix systems and Windows offer no stable system call numbers for this, or none that
rustix uses, so the calls go through the system's own library there.

## Open work

See the [implementation order](roadmap/README.md) for active plans and dependencies.

[Native runs](native-runs.md) records completed platform runs and
[native kernel verification](native-kernel-verification.md) tracks remaining
native host checks (including Windows IOCP DNS cancellation, FreeBSD kTLS,
Intel macOS, OpenBSD, DragonFly, illumos and Solaris).

- Kqueue identity keys for non-IP socket families beyond Unix-domain sockets.
- Extend protocol routing beyond the initial TLS 1.3 record and QUIC routes,
  and wire verified kernel RX zero-copy primitives behind `RecvZeroCopy`.
- Implement hardware sparse memory driver bindings and operation
  routes as their platform contracts become verifiable. The [coverage matrix](coverage.md)
  and [option catalogue](options.md) track status.
