# Charon architecture

The design, the invariants it keeps, what is built, and what is still open.
Choices that are easy to get wrong are explained under
[Design decisions](#design-decisions); the vocabulary is under
[Terms](#terms).

## Thesis

Readiness (reactor) APIs such as `epoll` and `kqueue` tell you when a call
will not block; you still make the call, and regular files always claim to be
ready. Runtimes built on them need a user-space thread pool for disk and path
work, cannot do zero-copy I/O (the caller keeps the buffer), and stall the
event loop whenever a blocking call slips through.

Charon is completion-based (proactor) everywhere: the caller hands over an
operation *and its buffer* and later receives a completion. Backends that are
natively completion-based map directly; readiness backends and blocking calls
are adapted behind the same contract, inside the engine.

## Terms

| Term | Meaning |
|---|---|
| Operation | One request (`SyscallOp`): read, write, fsync, timeout, or a node in an `OpGraph` |
| Graph | A topologically ordered DAG of operations, dependencies and buffer handoffs |
| Engine | The state machine that owns every in-flight operation (`engine::Engine`) |
| Slot | An operation's entry in the engine's fixed-size in-flight table |
| Cookie | 64-bit identifier of an operation: kind, slot, generation (`CompletionCookie`) |
| Ticket | The caller's proof of an accepted operation (`Ticket<Running>`, `Ticket<Canceling>`) |
| Completion | The one terminal result of an accepted operation, outcome and buffer included |
| Backend | A kernel interface, `Inline`, `CpuBound`, or `BlockingPool`, one bit in `BackendMask` |
| Driver | The code that runs operations on one backend (`sys/`, `pool.rs`) |
| Primary | The one driver that owns the engine thread's wait |
| Decline | A driver's "not for me, nothing happened"; the next backend is offered the operation |
| Reject | The engine's "not accepted"; the operation comes back intact (`Rejected`) |
| Limbo | The `Canceling` phase: cancellation requested, the backend not yet done |

## Layers: an explicit state machine, with async on top

Charon's core API is an explicit, poll-driven state machine. Futures are an
optional layer over it, not the foundation.

```text
 application code
      |                          |
      | async/await              | explicit calls
      v                          |
 task::Driver / executor hooks   |   Future frontend & feature-gated runtime
 (Future, Waker, block_on)       |   adapters: hold no buffers, add no guarantees
      |                          |
      v                          v
 engine::Engine   submit / submit_graph -> Ticket   cancel -> Ticket<Canceling>
                  queue + flush (staged batch), submit_chain (linked) -> Tickets
                  reap / wait -> Completion (with TerminalOutcome + buffers)
                  wait_or_wake -> Completion | Remote | Idle
                  remote() -> Remote: wake from any thread
                  (planned: DAG scheduler, KTLS/protocol lowering, HardwareCaps)
      |
      v
 drivers   Inline -> kernel async/readiness (sys/) -> CpuBound (Rayon) -> BlockingPool
           start -> Accepted | Declined | Rejected; cancel, poll -> terminal events
      |
      v
 kernel interfaces, CPU/SIMD/crypto offloads, Rayon & blocking worker threads
```

**The state machine.** The engine is plain data plus methods. Every call does
a bounded amount of work and returns; nothing runs unless the caller calls
`submit`, `queue`, `flush`, `submit_chain`, `cancel`, `reap`, `wait` or
`wait_or_wake`. A `Remote` only interrupts a waiting engine; it runs
nothing. Two state machines nest:

- Per operation, in the type system:
  `Unsubmitted -> InFlight<Running> -> InFlight<Canceling> -> Completed`,
  enforced by typestates on `IoBuf` and `Ticket`.
- Per engine, in data: the slot table maps each live cookie to a `Flight`
  (which backend runs it, `Running` or `Canceling`), and drivers keep their
  own per-slot state (`slots::BySlot`).

There is no executor, no waker, no hidden thread and no callback in this
layer. Completions are values the caller pulls out.

**The async layer.** `task.rs` maps the state machine onto `Future`:

| State-machine call | Async view |
|---|---|
| `Engine::submit` | `Driver::submit` returns an `Operation` future (already in flight) |
| `Engine::reap` / `wait` | `Driver::turn` routes completions to futures and wakes them |
| `Engine::cancel` | dropping an `Operation` |
| `Completion` | the future's output |

It holds no buffer and makes no decision the engine would not: dropping a
future only requests cancellation, and the buffer still comes back through
the engine. Anything the async layer does can be done without it.

**Why this split.**

- *Ownership is decided once.* Buffer lifetimes, cancellation and capacity
  live in the state machine, where the types can check them. An executor
  cannot break them, because it never touches a buffer.
- *No runtime lock-in.* Any executor, or none, can sit on top: `task`'s
  minimal `block_on`, an existing runtime's reactor hook, a GUI or game loop
  that calls `reap` once per frame, or a C API over `submit`/`reap`.
- *Deterministic tests.* Engine tests drive the state machine directly,
  call by call, without an executor in the way.
- *Cost is explicit.* Without the async layer there are no wakers, no
  reference counting of tasks and no allocation per await.

What the async layer must not do: own or free buffers, hide a blocking call,
start operations lazily on first poll (operations are in flight from
`submit`), or add guarantees the engine does not give.

## Where Charon sits

An asynchronous interface can be classified on separate axes: layer,
execution representation, I/O progress contract, scheduler topology, resource
model and cancellation contract.

| Axis | Charon |
|---|---|
| Layer | Userspace API over the kernel ABI |
| Execution | Explicit state machine (`submit` / `reap`) in `engine`; stackless futures as an optional layer in `task` |
| I/O progress | Completion, on every backend |
| Scheduler | Strict shard: one engine per thread, neither `Send` nor `Sync`; blocking work on scoped pool threads |
| Resources | Buffer owned by the engine until the terminal completion; descriptors borrowed (duplicated where needed) or registered |
| Cancellation | Best effort. Acknowledged by the operation's own terminal completion, which carries either `Canceled` or the real result |

## Contract

What the engine promises, whatever the backend. Each promise has an id
(P1–P10) that a `Quirks` flag or an opt-in tier names when it gives the
promise up (`AGENTS.md` §18); ids are append-only and never renumbered.
Without any opt-in (no flag set, no `unsafe` opt-in call, no opt-in
`--cfg`), every promise holds exactly.

- **P1. Safe calls cannot cause undefined behaviour.** No sequence of safe
  calls into charon, on any backend, lets memory change under a live
  reference or be freed while the kernel can still reach it. A `Quirks`
  flag (tier T1) never gives this up; only an `unsafe` opt-in (T2 and
  above) can, and then the caller carries the obligation it states.
- **P2. Exactly one completion per accepted operation**, and none for a rejected
  one. Completions arrive in no particular order. Each carries a
  `TerminalOutcome` that says whether the operation completed, was
  cancelled or failed, and what it did before a cancel or a failure.
- **P3. A rejected operation comes back intact** (`Rejected`):
  `Unsupported` if no active backend takes it, `Busy` if the engine is
  full, `BadDescriptor` for a stale registration, or the backend's own
  refusal. (Planned, decision 27: `NeedsOptIn` where a route exists behind
  an opt-in the caller has not taken.)
- **P4. Resources stay valid until the last native access has ceased.**
  In-flight buffers live in the engine's slot table; neither dropping a
  ticket, dropping a future nor dropping the engine frees one early. Pool
  workers are scoped threads, so the engine's scope cannot end while one
  still runs. If teardown cannot reach quiescence, buffers are leaked, never
  freed. Where the kernel alone decides when quiescence comes (a zero-copy
  send's release, `docs/quirks.md` Q1), teardown waits for it unless the
  user opts into a bounded wait followed by a leak (`Quirks`).
- **P5. Every accepted operation has room for its terminal result.** Under
  io_uring a single-shot operation produces at most three completion
  entries: its own, a zero-copy send's `IORING_CQE_F_NOTIF`, and one for a
  cancel request. In-flight operations are capped at a third of the
  completion queue, less two entries for the wakeup poll (`capacity_for`,
  proven for every queue size by `capacity_leaves_room_for_every_entry`),
  and the ring asks for a completion queue four times its submission queue
  (`IORING_SETUP_CQSIZE`), so the cap does not fall below it up to 16384
  entries; above that the kernel's 65536-entry limit lowers the cap, which
  `Engine::capacity` reports. More than 32768 entries is rejected, not
  clamped (`docs/quirks.md`, "Limits"; clamping is a planned T1 opt-in). Multishot streams reserve
  explicit CQ headroom and bounded provided buffer rings so bursty events
  cannot starve other slots. `Busy` is also the backpressure signal.
- **P6. The engine thread does not block on I/O.** Readiness drivers only attempt
  transfers that should not wait: `RWF_NOWAIT` on Linux, transfers bounded by
  the reported amount on kqueue. FreeBSD blocking pipe writes are also capped
  at 512 bytes (`PIPE_BUF`) to avoid direct writes that wait for a reader.
  Storage goes to the pool. Caveat for kqueue:
  if another process drains a blocking descriptor between the event and the
  read, the read blocks; give such descriptors `O_NONBLOCK`. `Inline`
  execution only accepts operations and targets proven to never block and to
  finish in bounded O(1) time (for example `/dev/null`, `/dev/zero`,
  `/dev/full`, classified once when registered); unknown character devices
  and borrowed descriptors decline.
- **P7. A transfer the descriptor cannot perform fails at once.** Readiness
  drivers check the access mode before waiting, so writing to a read-only
  descriptor reports `EBADF` as io_uring does, instead of waiting forever.
- **P8. No worker can block forever.** The blocking pool accepts only storage
  descriptors (regular files and block devices; disk handles on Windows) and
  bounded unparallelizable work, so shutdown always completes. Planned
  `CpuBound` (Rayon) tasks are similarly scoped or barriered inside
  `Engine::scope` so no worker outlives an in-flight buffer.
- **P9. Explicit permanent registrations.** Associating a Windows handle with an
  IOCP port is permanent; pipes and sockets on Windows must be registered
  explicitly (`Engine::register`) rather than implicitly on submit.
- **P10. An operation does what it names, or is refused.** A backend is
  used only if this build has a driver for it and its probe passed, and
  only if it keeps every guarantee the operation names (`AGENTS.md` §8). A
  parameter a backend cannot honour (the current file position on a
  Windows overlapped handle, a ring larger than the kernel allows) is
  rejected, not substituted, and an operation is never degraded (a copy
  for a zero-copy send, advice on less or more memory than the buffer)
  without an opt-in.

### What cancelling means per backend

| Backend | Cancel request | Outcome |
|---|---|---|
| io_uring | `IORING_OP_ASYNC_CANCEL` | `Canceled(NoEffect)`, or the real result if it finished first. An operation blocked in an io-wq worker is interrupted and ends with `-EINTR`, which the engine reports as `Canceled(NoEffect)` for an operation it asked to cancel whose failure means no effect (`cancelled_splice_moves_nothing`, cancelling at once and after 50 ms); one whose failure is uncertain (`FsSync`, `Fallocate`, modifying path operations) stays `Failed { Interrupted, Uncertain }`. A zero-copy send whose result has arrived cannot be cancelled (`docs/quirks.md` Q1). A `LinkTimeout` cannot be cancelled by its own ticket: `IORING_OP_ASYNC_CANCEL` does not search link timeouts, so it runs to its deadline (`cancelling_either_end_of_a_bounded_operation`); cancelling the operation it bounds cancels both. *Unverified:* that `-ECANCELED` comes only before any transfer for every opcode |
| epoll, kqueue | Deregister the readiness wait | `Canceled(NoEffect)` at once if no transfer happened yet |
| IOCP | `CancelIoEx` | `Canceled(NoEffect)` or `Canceled(Partial(n))` from the packet's byte count (`ERROR_OPERATION_ABORTED`), or the real result |
| Timers (all) | Remove the deadline | `Canceled(NoEffect)` at once if it has not fired |
| Blocking pool | Withdraw the job | `Canceled(NoEffect)` if no worker started it; otherwise the real result |
| `CpuBound` | Nothing: a copy is bounded | The real result, as for `Inline` |

No backend reports `Canceled(Committed)` yet. That value is for operations whose
effect cannot be undone and that report no byte count (planned path
operations).

## Kernel landscape

| OS | Interface | Model | Async coverage of I/O calls (estimate) | Still needs a thread pool for |
|---|---|---|---|---|
| Linux | `io_uring` | completion, shared rings | ~85 %: sockets, file data, open/stat/unlink/rename, splice, futex, timers | DNS |
| Linux | `epoll` (+ `libaio`) | readiness (+ `O_DIRECT` AIO) | ~25 % | buffered file I/O, metadata, paths, DNS |
| Windows | IOCP / Overlapped, RIO, `IoRing` | completion | ~55–60 %: sockets, file data, pipes | `CreateFileW`, delete, rename, registry, DNS |
| FreeBSD | `kqueue` + kernel AIO | readiness + AIO | ~45 % | paths, metadata, DNS |
| macOS | `kqueue` | readiness | ~35 % | all file I/O, paths, DNS |

The percentages are rough estimates, not measurements.

Windows pieces: *Overlapped* is the per-request tracking primitive; *IOCP* is
the completion queue and thread scheduler over it (one syscall per
submission); *RIO* is sockets only with pre-pinned buffers; *IoRing* is the
`io_uring` look-alike, storage only so far.

## Backends

`Backend` currently has 22 variants, one bit each in `BackendMask` (`u32`,
leaving room for planned backends such as `RdmaVerbs`); bit
position is priority. Drivers exist today for these:

| Backend | Driver | Serves | Notes |
|---|---|---|---|
| `Inline` | `inline.rs` | read/write on registered Linux `/dev/null`, `/dev/zero`, `/dev/full` up to 64 KiB (an unmeasured limit); zero-length timeouts | Runs during `submit`; `register` identifies devices by number (1:3, 1:5, 1:7), not path, so submission makes no probe syscall; declines borrowed descriptors and everything else, including other character devices |
| `LinuxIoUring` | `sys/uring.rs` | read, write, send, recv, socket, accept, connect, shutdown, open, close, statx, mkdir, unlink, rename, fsync, timeout, cancel | Opcodes probed with `IORING_REGISTER_PROBE`; sends carry `MSG_NOSIGNAL`; a connect address lives in a per-slot array, like a timeout's timespec; path operations' directories are held per slot (see **Paths**) |
| `LinuxEpoll` | `sys/epoll.rs` | read/write/send/recv on pollable descriptors, accept/connect on non-blocking sockets, timeout, cancel | Used when io_uring is unavailable; declines regular files |
| `DarwinKqueue` / `BsdKqueue` | `sys/kqueue.rs` | read/write/recv on pollable descriptors, send on BSD and macOS 11+ deployments, accept/connect on non-blocking sockets, timeout, cancel | macOS, FreeBSD, DragonFly. Declines storage |
| `WinIocp` | `sys/iocp.rs` | read/write/send/recv on registered overlapped handles, timeout, cancel | Declines unregistered handles; send/recv are `WriteFile`/`ReadFile` on the socket handle; no socket creation, accept, connect or shutdown yet (`AcceptEx`/`ConnectEx` are open) |
| `CpuBound` | `cpu.rs` (`CpuPool`) | copies between two buffers above `INLINE_COPY_MAX` | `rayon` feature only; rayon's global pool, shared by every engine; declines everything else to the next backend (step 7) |
| `BlockingPool` | `pool.rs` | read, write, fsync on storage; socket creation, shutdown, open, close, mkdir, unlink and rename on Unix; file metadata on Linux and kqueue targets | Every platform; never a socket transfer or a wait for a connection, since those can block forever (`socket` and `shutdown` return at once; creating, removing and renaming an entry touch no file contents; `open` is non-blocking, so it never waits for a FIFO's other end; `close` waits at most for a bounded flush or linger) |

**Darwin sends.** The build queries rustc's deployment target for the
crate. On macOS 11 or later, XNU honours `MSG_NOSIGNAL` on the socket
send path. This is part of the deployment ABI, which Apple Silicon
builds already require. Intel builds may also target that ABI by setting
`MACOSX_DEPLOYMENT_TARGET`. Builds targeting earlier releases or other
Apple systems decline `Send`. The checked route keeps the socket's
`SO_NOSIGPIPE` setting and the process signal disposition intact.
`tests/sigpipe.rs` checks a live send and a closed peer with the process
at the default `SIGPIPE` disposition. Socket reads and writes using
`MSG_DONTWAIT` use the caller's length, so kqueue's readiness byte
estimate cannot shorten a datagram.
[Rust platform support](https://doc.rust-lang.org/rustc/platform-support/apple-darwin.html),
[XNU send implementation](https://raw.githubusercontent.com/apple-oss-distributions/xnu/xnu-7195.50.7.100.1/bsd/kern/uipc_syscalls.c).

**Durability.** On Apple systems the pool uses `F_FULLFSYNC` for
`FsSync`, including data-only syncs. Its error is a failed completion
with uncertain effect. `file_write_sync_read` covers both sync modes,
and `a_sync_refuses_when_the_drive_flush_is_unavailable` distinguishes
the route from a host-only flush on macOS.

**Sockets.** `Socket` and `Accept` create descriptors that are always
non-blocking and close-on-exec (on macOS the flags are set right after the
call, so a concurrent `exec` can leak one). The driver reports the new
descriptor's number as its result, and the engine adopts it as an
`OwnedFd` in `finish`, the one place a completion is built; the outcome is
`Completed(0)`, never the number. A descriptor whose event is never
finished leaks only when the engine leaks its slots after a failed drain.
Readiness drivers accept and connect only on non-blocking sockets (a
blocking one is rejected with `InvalidInput`), because `accept` and
`connect` take no per-call "do not wait" flag; io_uring takes either
(`blocking_listeners_are_refused_by_readiness_only`; verified on Linux 7.3
only, like io_uring's connect completing only once connected). A readiness connect is
registered for writability before `connect` is called, so declining stays
side-effect free, and it succeeds only once `SO_ERROR` is clear and the
socket has a peer. A cancelled connect is `CancelEffect::Uncertain`: the
handshake runs on in the network stack (not pinned: a connect cannot be
kept pending on loopback). Today `Socket`, `Bind`, `Listen`, `Connect`
and `Accept` cover only IPv4 and IPv6 `SOCK_STREAM` and `SOCK_DGRAM`;
full coverage of OS socket families (`AF_*`), all five socket types
(`Stream`, `Datagram`, `SeqPacket`, `Raw`, `Rdm`), family-typed
`SocketAddress`, `SendMsg`/`RecvMsg`, and dedicated cross-process
handle/descriptor and `HandleSource` buffer transfer (`SendHandles`,
`RecvHandles`) is planned (`docs/sockets.md`, decisions 47 and 48).

**Paths.** `OpenAt`, `MkdirAt`, `UnlinkAt` and `RenameAt` take their paths as
`path::KernelPath`, built from a `CString` (so no interior NUL) and handed
back in `Done` without a copy. It owns its bytes through a raw pointer,
not a `CString`, because the kernel reads them after `submit` returns
(io_uring copies a path when it prepares the entry, which for a staged or
linked entry is later; pool workers read it on their thread) and a moved
`Box` would assert uniqueness (§9). A path is resolved against an
optional directory (`None`: the current directory when the operation
runs). io_uring names that directory by number and looks it up only when
it issues the entry, in a worker thread, so the driver keeps a reference
of its own per slot until the completion: the engine's descriptor for a
registered directory (never its fixed-file index, which the kernel
refuses for path opcodes), a duplicate for a borrowed one
(`a_borrowed_directory_may_be_closed_once_submitted`, which fails without
the hold). The pool holds the same references. Failures and cancels of
`MkdirAt`, `UnlinkAt` and `RenameAt` have no effect: each changes the
namespace atomically or not at all. `OpenAt` takes `FileAccess` and a
Win32-style `Disposition` instead of raw flags, always opens close-on-exec,
without a controlling terminal and non-blocking (the flag stays set; a
FIFO open must not hold a pool worker), creates with mode `0o666` less the
umask, and is adopted like a created socket. Its failure is `Uncertain`
when the disposition may create or empty a file; truncating without write
access is rejected with `InvalidInput`.

**Statx.** On Linux, `Statx` asks for the basic fields (`STATX_BASIC_STATS`) into a
caller-allocated `path::MetadataBuf` (a raw-pointer owner, like
`KernelPath`), which comes back in `Done::Statx` for reuse. The engine
decodes it in `Held::complete`, only after a success, into `op::Metadata`:
every field is `None` unless the kernel set its bit in `stx_mask`, the file
type goes through rustix's `FileType` (unknown types become
`FileKind::Other`), and a nanosecond count of a billion or more is dropped
(`decodes_only_fields_the_kernel_marked_valid`, which runs under Miri). An
empty path with `AT_EMPTY_PATH` describes the directory descriptor itself.
On kqueue targets the pool fills the same metadata through `fstatat`, or
`fstat` when an empty path names the descriptor.

**Close.** `Close` takes an `OwnedDescriptor`; the engine keeps it in a
`ManuallyDrop` while in flight, so an abandoned slot never closes a number
that may already name another file. A cancellation reported before the
close hands it back in `Done::Close(Some(..))`
(`a_cancelled_close_hands_the_descriptor_back`, on the pool only: io_uring
usually runs a close during submission, so its cancel path is not pinned);
every other outcome counts as closed, since
Linux releases the descriptor even when `close` fails (`Uncertain`). The
pool reports `close`'s error through rustix's `try_close`.
macOS and the BSDs run these operations on the pool. Tests run natively
on macOS and FreeBSD. Windows path operations are planned.

**Fallocate.** `Fallocate` takes an `op::Allocation` (`Reserve`,
`ReserveKeepSize`, `PunchHole`, `ZeroRange`) instead of raw
`FALLOC_FL_*` flags, and a `NonZeroU64` length. A range ending past
`i64::MAX` is rejected with `InvalidInput` before any backend sees it,
since the kernel takes signed offsets. A failure may have changed part
of the range, so it is `Uncertain`. On Linux, io_uring and the blocking
pool run all modes. On Apple systems the pool uses `F_PUNCHHOLE` for
`PunchHole` and rejects other modes at submission. The file system checks
alignment and may reject the command. Darwin runs
`punch_hole_preserves_length_and_neighbouring_blocks` against the file system
and checks that other modes return the operation intact.

**Zero-copy sends.** `SendZeroCopy` is `Send` with the kernel reading the
buffer in place (`IORING_OP_SEND_ZC`, `MSG_NOSIGNAL`). The kernel posts
the result flagged `IORING_CQE_F_MORE`, and a second entry flagged
`IORING_CQE_F_NOTIF` once it no longer reads the pages. The io_uring
driver keeps the result per slot and reports one event at the
notification, so the engine hands the buffer back only after the last
access (`zero_copy_sends_complete_after_the_release_notification`, which
also counts the held-back result; without the hold-back the engine sees a
second event for a finished slot). The kernel posts both entries even
when the send fails, as on a Unix-domain socket, which cannot send
zero-copy (`Unsupported`). Only io_uring runs it; other backends reject
it rather than fall back to a copying send (a copying send is a planned
T1 opt-in, decision 27).

For TCP the notification comes when the peer has acknowledged the data, so
a peer that stops reading keeps the send in flight: it counts against the
capacity, a cancel after the result changes nothing, and it completes with
the bytes sent once the peer reads
(`zero_copy_holds_the_buffer_until_a_stalled_peer_reads`). Teardown waits
for it by default; `Quirks::LEAK_UNRELEASED_ZERO_COPY` bounds that wait by
`Config::release_grace` and leaks the buffers instead (`docs/quirks.md`
Q1).

**Splice and tee.** `Splice` moves bytes between two descriptors, at least
one a pipe, inside the kernel; `Tee` copies between two pipes without
consuming. Both complete with the byte count, and a failure moved nothing
(the kernel reports a short count instead). io_uring looks the input end
up by number only when the operation runs, after `submit` returns, so the
driver holds its own reference to it per slot, as for a path operation's
directory, and never passes it as a fixed-file index
(`splice_input_may_be_closed_once_submitted`, which fails without the
hold); the output end is the entry's ordinary target. Only io_uring runs
them: a pipe end can wait forever for its peer, which the pool must never
do, and a readiness driver would have to wait on two descriptors at once,
which the epoll driver does not yet do. The routing table still lists the
pool and epoll; both decline. A cancelled splice waiting on an empty pipe
is `Canceled(NoEffect)` (`cancelled_splice_moves_nothing`). *Not pinned:*
splicing into a pipe whose readers are gone gives `BrokenPipe`; whether
the kernel also raises `SIGPIPE` there is untested (Rust programs ignore
it by default).

**File-range copies.** `CopyFileRange` copies up to `len` bytes between
two regular files inside the kernel (`copy_file_range(2)`), at explicit
offsets or each file's position, and completes with the bytes copied (zero
at end of input). io_uring has no opcode for it, so the routing table names
only the pool, which takes it when both ends are regular files (the only
kind the kernel accepts) and holds its own reference to each; anything
else, including a pipe that could make a worker wait, is declined, leaving
no backend (`Unsupported`, `copy_file_range_takes_no_pipe`, either end).
Files on two file systems fail with `CrossesDevices` unless both are of a
type that copies between its instances
(`copy_file_range_reports_crossing_file_systems`; `docs/quirks.md`,
Limits; copying through user space is a planned T1 opt-in). Offsets past
`i64::MAX` are rejected with `InvalidInput`. A failure is `Uncertain`:
the system call reports a short count where it can, but a server-side copy
on a network file system may have written part of the range before failing.
Linux only; FreeBSD has the call too but is not routed yet.

**Transfers.** `Transfer { from, to, len }` moves up to `len` bytes
between two `Endpoint`s: a buffer, a registered `Seekable` at an offset,
or a registered `Sequential` (decision 39). Descriptor ends are
registered only, so the kind is the type and offsets go by type; submit
makes no system call to classify (ruled "Registered only", journal
`COMPLETION-ENGINE:0129`). Registration also records what carries a
descriptor's bytes (`sys::Medium`: socket, pipe, other, by `fstat`), and
the engine lowers each transfer by a match over the two ends and active
backends: direct single-request cells (`Write`/`Read` at the file's
offset, `Send`/`Recv` on a socket, `Write`/`Read` on a pipe or device,
`CopyFileRange` between two files when supported, `Splice` where one end
is a pipe and the other a file, pipe or socket when supported), or
two-step copy through a preallocated engine bounce buffer (`src/bounce.rs`)
for descriptor-to-descriptor cells with no single kernel route (file ↔
socket, socket ↔ socket, device ends, or file/pipe/socket pairs when
`CopyFileRange` or `Splice` is unavailable). Admission routes direct
cells as `Request::kind`, so drivers never see `Transfer`, and
`Engine::supports(Transfer)` asks whether any of `TRANSFER_ROUTES` runs.
A buffer end is capped at `len` and comes back in `Done::Transfer(Some(buf))`;
descriptor-to-descriptor transfers report `Done::Transfer(None)`. Two-step
bounce copies lease one buffer from `Config::handoff_buffers` (returning
`Busy` if none is free) and cap Step 1 at `Config::handoff_buffer_size`,
holding both endpoints until Step 2 completes; if a `Sequential` source
had bytes read in Step 1 and Step 2 fails, cancels, or makes partial
progress, `bounce::step` reports `CancelEffect::PartialLoss` /
`FailureEffect::PartialLoss` (`TerminalOutcome::lost()`), whereas a
`Seekable` source leaves unread/unwritten bytes at their file offset.
Buffer-to-buffer transfers stay `Unsupported` (`"Planned for now"`), and
a transfer in a chain (`submit_chain`) is rejected as `Unsupported` by the
operation's own kind. In `charon::coverage`, `Transfer`'s cell is derived
from its routes: native where one is, with the worst opt-in among them.
Pinned by `transfer_lowers_by_kind_and_medium`,
`transfer_between_a_buffer_and_a_file`, `transfer_between_a_buffer_and_a_stream`,
`transfer_splices_where_a_pipe_is_an_end`, `transfer_splices_between_streams`,
`transfer_copies_between_files`, `transfer_bounces_between_file_and_socket`,
`transfer_bounces_between_sockets`,
`transfer_bounces_between_files_without_copy_file_range`,
`transfer_bounce_respects_budget_and_buffer_size`,
`transfer_bounce_partial_loss_on_sequential_source`,
`transfer_bounce_holds_both_ends_and_cancels_step2_with_partial_loss`,
`transfer_bounce_via_queue_and_graph`,
`a_failed_copy_between_files_is_uncertain`,
`a_transfer_to_a_closed_peer_has_no_effect`,
`a_refused_transfer_comes_back_intact`,
`transfers_are_refused_without_a_route`, `detach_waits_for_a_transfer` and
`detach_waits_for_a_transfer_into_its_end`.

**Memory advice.** `MemAdvise` hands the kernel an `Advice` about a
buffer's whole capacity (`madvise(2)`) and returns the buffer, `len`
unchanged, completing with zero: through `IORING_OP_MADVISE` on io_uring,
or a pool worker (the work touches only the buffer's pages, so it ends).
On kqueue systems the pool accepts `WillNeed` for whole pages. Other advice
returns `Unsupported` at submission with the original buffer intact.
`Advice` is a closed set that never changes bytes after the completion
(`WillNeed`, `DontNeed`, `Cold`, `PageOut`, `PopulateRead`,
`PopulateWrite`, `HugePage`, `NoHugePage`); `MADV_FREE`, which lets the
kernel empty memory later under a reader, and advice that reaches beyond
the buffer (`MADV_REMOVE`, fork and dump flags) are left out, as is
`MADV_COLLAPSE`, which rustix does not name yet. The kernel rounds a range
out to whole pages, so a buffer that does not start on a page and span
whole pages is rejected with `InvalidInput` before any backend sees it
(`mem_advise_rejects_buffers_that_are_not_whole_pages`, with half-page
slab granules and heap memory). The page is the one mapping the buffer,
`KernelSource::page_size` (base pages unless a source says otherwise; a
`SlabSlice` reports its slab's `PageSize`): on hugetlb the kernel fails
`DontNeed` from an unaligned start and rounds the end down to a whole huge
page (`mm/madvise.c`), so a 4 KiB granule of a `Huge` slab would complete
having advised nothing and is rejected too
(`mem_advise_rejects_parts_of_huge_pages`, with a source claiming huge
pages; no real hugetlb slab is tested without a reserved pool). A
`SlabSlice` of at least its slab's page qualifies, in line with the
`GranuleOrder` rule. `DontNeed` empties
private anonymous memory (`mem_advise_dont_need_empties_the_buffer`;
other advice keeps the bytes, `mem_advise_keeps_the_bytes_for_other_advice`;
populating maps the pages, `mem_advise_populates_pages`, read from
`/proc/self/pagemap`). On a slab pinned with io_uring it is rejected
(`InvalidInput`): the process would map fresh pages while the buffer
table keeps the old ones, so fixed transfers would send bytes the buffer
no longer holds (`dont_need_splits_a_pinned_page_from_its_mapping` pins
the kernel side, `mem_advise_refuses_dont_need_on_pinned_slabs` the
refusal; `docs/quirks.md`, Limits). That check runs when the advice is
described, so `register_slab` closes the other order: while a `DontNeed`
on the slab is in flight (staged or running) it reports `Busy`
(`register_slab_refuses_while_dont_need_is_in_flight`; registering first
was seen to send the old bytes). Each of these refusals is the default
of a planned opt-in (`docs/quirks.md`, "Opt-ins", for the tier of each).
A failed `DontNeed` is `Uncertain`
(it may have emptied some pages), any other failure `NoEffect`
(`only_dont_need_fails_uncertainly`); a cancelled advice never ran and is
`NoEffect`, its bytes intact (`mem_advise_cancel_returns_the_buffer`, which
sees both a cancel in time and a completion first on every primary).
Capacities above `u32::MAX` are rejected rather than cut short
to io_uring's 32-bit length (`mem_advise_rejects_more_than_u32_bytes`, on
a 4 GiB-and-a-page mapping).

The other 14 bits (`LinuxLibaio`, `WinIoRing`, `WinRio`, `WinApc`,
`WinEventWait`, `DarwinDispatchIo`, `DarwinPosixAio`, `BsdKernelAio`,
`SolarisEventPorts`, `SolarisDevPoll`, `PosixAio`, `PosixPoll`,
`PosixSelect`, `PosixSigio`) are routing data only: their table rows are
complete, but no driver exists, so they never become active.

Planned backend tiers fit into this priority order (lowest bit wins):

1. **`Inline` (bit 0, built):** non-blocking, bounded-runtime operations
   (proven memory/character devices such as `/dev/null`, `/dev/zero`,
   `/dev/full`, zero-duration no-ops, small `buf -> buf` copies/SIMD under a
   size threshold). Executes immediately and posts into the engine's ready
   queue without kernel ring overhead.
2. **Native kernel async & RDMA:** `LinuxIoUring`, `WinIoRing`, `WinRio`,
   `WinIocp`, `AF_XDP` (Linux zero-copy L2 socket rings), `RdmaVerbs`, etc.
3. **Readiness adapters:** `LinuxEpoll`, `DarwinKqueue`, `BsdKqueue`
   (including planned OpenBSD/NetBSD; OpenBSD lacks `EVFILT_USER` and
   needs a self-pipe notifier), `SolarisEventPorts`, `SolarisDevPoll`, etc.
4. **`CpuBound`:** unbounded-runtime parallelizable CPU/memory work (`buf ->
   buf` copies, SIMD transforms, hashing, userspace AEAD/TLS/QUIC framing)
   dispatched on Rayon, declining/falling back to `BlockingPool` when work
   cannot be parallelized (such as kernel-space `fd -> fd` copies or
   sequential streams) or when the Rayon feature is disabled.
5. **`BlockingPool`:** lowest-priority fallback for storage I/O and
   unparallelizable blocking calls.

An engine has at most one primary driver, which owns the thread's wait,
plus the auxiliaries (`BackendMask::AUXILIARY`: `Inline` and
`CpuBound` and `BlockingPool`). The engine maps a backend to its
driver through one function (`Lane::of`), so a new auxiliary is a new
lane, not a new `if` in every call.

## Design

### Typestates (`src/state.rs`)

- Simple states are empty enums: `Unsubmitted`, `Completed`, `Running`,
  `Canceling`.
- States with a state of their own are zero-sized structs: `InFlight<P: Phase>`.
- Marker traits (`BufState`, `UserOwned`, `Phase`) are sealed by a `pub` trait
  in a private module, so no private item appears in a public bound and no
  lint has to be suppressed.
- Every marker derives the full trait set (`Clone, Copy, Eq, Ord, Hash`, …),
  asserted at compile time, so containers generic over a state never gain an
  unsatisfiable bound.
- `compile_fail` doctests, annotated with their error codes, prove the
  boundaries: no outside state (E0277), no access to the seal (E0603), no
  bytes while in flight (E0599), no refilling a completed buffer without
  `reset` (E0599), no second cancel with one ticket (E0382).

### Buffer lifecycle (`src/buf.rs`)

```text
Unsubmitted --accepted--> InFlight<Running> --cancel--> InFlight<Canceling>
     ^                           |                              |
     |                           +------ terminal result -------+
     |                                          v
     +----------------- reset ------------- Completed
```

`IoBuf<S: OpaqueSource, St: BufState>` exposes its bytes only when
`St: UserOwned` and `S: CpuAccessible` (reading) or `S: CpuWritable`
(writing). The in-flight states have no
accessors and are only ever held by the engine.

Six `unsafe trait`s. All start from `OpaqueSource` and then fork: one
branch reaches the memory through an address, the other through a
descriptor (decisions 31, 33, 34, 35):

```text
OpaqueSource --+-- KernelSource -- MemorySource -- CpuAccessible -- CpuWritable
               +-- HandleSource
```


- `OpaqueSource`: memory of a fixed size that the value holds, which
  this process may have no address for (device memory reached through a
  handle). It carries `capacity`; `IoBuf` needs only this, so a buffer
  set may hold such a member. No operation takes one: the engine and
  every operation need `KernelSource` (`compile_fail` in `buf.rs`).
- `HandleSource`: also a descriptor (`BorrowedDescriptor`) the value
  keeps open, naming the same object for its whole life, and an
  `offset`: the `capacity` bytes from there in that object are the
  memory (a `memfd`, a `dma-buf`, a file). Nothing about the contents or
  who else reaches the object; code adding `capacity` to `offset`
  checks the sum. No address, so no accessor, and no operation takes it
  yet; mapping one (stage 2b) and transferring handle-backed buffers
  across processes (`SendHandles`, decision 48) are planned.
- `KernelSource`: a stable address across moves, address space the value
  holds, no Rust reference into it, usable from any thread. Nothing about
  the bytes: they may be changed from outside (a shared file mapping) or
  unbacked. The engine and every backend pass only the address to the
  kernel, which answers `EFAULT` for a byte it cannot reach
  (`truncated_mappings_fail_transfers`).
- `MemorySource`: also mapped readable, initialised, and written by
  nothing else (others may read it, as from a sealed `memfd`).
- `CpuAccessible`: also plain loads without side effects; gates
  `as_slice`.
- `CpuWritable`: also mapped writable, plain stores without side
  effects, and read by nothing else; gates `as_mut_slice`,
  `capacity_mut` and `fill_from`. A read-only view stops below it.

`Heap`, `SlabSlice` and a `ReadWrite` reservation's `VmSlice` are all
four; a `KernelOnly` one is `KernelSource` only (decision 36).

One engine takes one buffer type `S`; a *buffer set* lets that type be
one of several (decision 32). `buffer_set![A, B]` is
`Cons<A, Cons<B, Nil>>`, an enum that answers with its member's address,
capacity and page size (or descriptor and offset), and holds each
contract its members all hold, so one member without `CpuAccessible`
takes the accessors from the set, and a set of a `Heap` and a
`HandleSource` is neither branch, only `OpaqueSource`. `IoBuf::widen` puts a user-owned buffer in,
`IoBuf::narrow` takes it back out as its member type (or returns it
unchanged), keeping `len`. The set is an ordered list: a type listed
twice is ambiguous to narrow to, a compile error
(`buffer_sets_carry_every_member`, every Linux primary).

### Operations (`src/op.rs`)

- `SyscallOpKind`: flat `#[repr(u8)]` enum of all 35 operations the router
  knows. `COUNT`, `ALL`, `index` and `pick` (table lookup) come from one
  macro, the only place discriminants are cast.
- `SyscallOp<'e, 'fd, S>`: the operations that can be submitted today: `Read`,
  `Write`, `Recv`, `Send`, `Socket`, `Accept`, `Connect`, `Shutdown`,
  `SendZeroCopy`, `OpenAt`, `Close`, `Statx`, `MkdirAt`, `UnlinkAt`,
  `RenameAt`, `FsSync`, `Fallocate`, `Splice`, `Tee`, `CopyFileRange`,
  `MemAdvise`, `Timeout`.
- `TargetDescriptor<'e, 'fd>`: `Borrowed(BorrowedDescriptor<'fd>)` (a
  `BorrowedFd` on Unix, `BorrowedHandle` on Windows) or
  `Registered(ResourceId<'e>)`. `DirectoryDescriptor<'e, 'fd>`, where a
  path operation starts, takes only a `Registered<'e, Directory>`.
- `Resource<'e>`, `Registered<'e, K>`, `ResourceId<'e>`
  (`src/resource.rs`, decision 38): index plus generation into the
  engine's registered-file table, branded with the engine's invariant
  lifetime `'e`, typed by the kind found at registration; a stale one is
  rejected with `BadDescriptor`.
- `Ticket<P: Phase>`: non-clonable token returned by `submit`. `cancel`
  consumes `Ticket<Running>` and returns `Ticket<Canceling>`.
- `Completion<S>`: cookie, `TerminalOutcome`, and `Done<S>` carrying the
  buffer back as `Completed`.
- `TerminalOutcome`: `Completed(u32)`, `Canceled(CancelEffect)` or
  `Failed { error, effect: FailureEffect }`. `CancelEffect` is `NoEffect`,
  `Partial(NonZeroU32)`, `Committed` or `Uncertain`; `FailureEffect` is
  `NoEffect`, `Partial(NonZeroU32)` or `Uncertain`. `Partial` is non-zero by
  type, and a read buffer's length is the partial count. `to_result()`
  collapses an outcome into the classic `Result<u32, Error>`.
- The engine classifies once, at the completion boundary: a driver reports
  its result plus what moved before an error (`sys::Moved`: nothing, a byte
  count, or unknown). The operation kind decides a failure that reported no
  bytes. A failed read or write moved nothing (the OS reports a short count
  instead), and a failed `fsync`, `fallocate` or `connect` is `Uncertain`. It also
  decides a cancel that reported no bytes: a cancelled `connect` is
  `Uncertain` (the handshake goes on), every other one `NoEffect`. Work
  that panicked in the pool is `Uncertain`. One error overrides the kind:
  `BadAddress` (`EFAULT`, a byte of the buffer unreachable) with no bytes
  moved is `Uncertain` for every operation, because the kernel may have
  taken the input before the copy faulted: Linux frees a UDP datagram
  whose copy-out faults (`faulted_receives_lose_the_datagram`). A fault
  after some bytes is a short count, `Completed` (a window truncated to
  half, in `truncated_mappings_fail_transfers`).

### Routing (`src/backend.rs`)

`OP_BACKEND_TABLE: [BackendMask; SyscallOpKind::COUNT]` lists, per
operation, every backend structurally able to run it, built by a `const`
loop and checked at compile time to have no empty row. `candidates(kind,
active)` yields the viable backends best first; the engine offers the
operation to each until one accepts.

`src/coverage.rs` classifies the same pairs (decision 27): which kinds a
driver runs natively (`native`, the set each driver's `supports` reads),
which are planned or absent, and the worst opt-in tier of each. `const`
assertions keep it inside the routing table: a native kind must be routed
to a backend that has a driver and the mechanism.

### Engine (`src/engine.rs`)

```text
submit(op)
  |
  |-- describe: resolve the target, take raw parts of the still-unsubmitted buffer
  |       stale registered id ------------------------> Rejected(BadDescriptor)
  |-- reserve a vacant slot, build the cookie
  |       table full -----------------------------------> Rejected(Busy)
  |-- offer to each candidate backend, best first
  |       Declined: try the next one
  |       Rejected: stop --------------------------------> Rejected(error)
  |       none left ------------------------------------> Rejected(Unsupported)
  '-- Accepted: move the buffer to InFlight<Running>, fill the reserved slot
                                                          -> Ticket<Running>
```

The buffer changes state only after a backend accepts, so a declined or
rejected operation is returned exactly as given. Filling the reserved slot
cannot fail, so an accepted buffer is never handed back by mistake.

`Engine::scope(&pcb, &Config, |engine| ...)` borrows the process's
`ProcessControlBlock` (decision 28), creates the notifier, opens the first
allowed primary driver that passes its probe, starts the pool's scoped
threads, runs the closure, and tears everything down: cancel all, wait for
every terminal result, disconnect and join the workers. Teardown also runs
when the closure panics. If waiting fails, or a quirk's bounded wait runs
out (`Config::quirks`), the remaining buffers are leaked.

**Cross-thread wakeup.** `Engine::remote()` hands out a `Remote`
(`Send + Sync + Clone + 'static`). `Remote::wake` sets a flag (Release),
then notifies through its own duplicate of the primary's notifier. When
there is no primary it signals a one-slot channel that the pool's wait
selects on. `wait_or_wake` reports a completion first, then a pending
wakeup (`Wakeup::Remote`), then `Wakeup::Idle`. `wait` consumes and
ignores wakeups. `task::Driver::block_on`'s waker wakes through a
`Remote`, so a future woken from another thread is polled again even
while the engine waits in the kernel
(`foreign_wakeup_interrupts_the_kernel_wait`). A `Remote` may outlive the
engine; waking it then reaches a notifier nobody waits on.

`reap` polls the primary driver before reading the pool's channel. Consuming
the primary's wakeup resets the notifier first, so a worker that posts after
the channel read notifies again and its result cannot be missed while the
engine sleeps (`pool_results_always_wake_the_engine`).

### Memory

Everything sized by the engine's capacity is allocated once, in
`Engine::scope`, for the *configured* capacity (`Config::capacity`), which
makes that setting a memory budget even when io_uring lowers the effective
limit: the slot table and its free list, the registered-file table,
the drivers' per-slot state (`BySlot`), the ready queue, the pool's job and
result channels and its per-slot state array, and on Windows the `OVERLAPPED`
array and the name lookups' records (about 650 bytes per slot, most of it
the UTF-16 host), the reservation table (`Config::registered_reservations`
entries of one pointer each), the graph table (`Config::graphs` records
of about 3.5 KiB each: 3 624 bytes on 64-bit Linux — a node's predecessor
mask, cookie, expected byte count, and optional intermediate `GraphBuf`
slot per node, plus the stepper's state), the repeater table
(`Config::repeaters` records of about 8.6 KiB each: 8 840 bytes on 64-bit
Linux — the template's shape and sink descriptors, and each of 64 lanes'
instance state), the preallocated handoff/bounce
buffer pool (`Config::handoff_buffers` heap buffers of
`Config::handoff_buffer_size` bytes each — 16 buffers × 16 KiB = 256 KiB
by default), io_uring's per-slot timespec array, and the state shared by every `Remote` (an `Arc`, one duplicated
notifier descriptor and a one-slot channel). Per operation, the remaining costs are an `Arc` clone for registered
targets, a descriptor duplicate (a syscall) for readiness and pool
transfers, and, under epoll and IOCP, a timer-heap entry whose space is
reserved up front but can grow while cancelled timers wait to surface.
A `Reservation`'s granule table (one byte per granule) is allocated when
the caller creates it, before the scope, as a slab's free list is.

### Drivers (`src/sys/`)

- **io_uring:** raw `rustix::io_uring`, one kernel entry per `submit`.
  `queue` stages an entry without entering the kernel, and the next
  `flush`, `submit`, `cancel` or poll hands every staged entry over. When
  the submission queue is full, staging hands the staged entries over first.
  `submit_chain` stages its entries contiguously with `IOSQE_IO_LINK` on
  all but the last. It validates every entry first, then makes room and
  enters once. If the kernel consumes nothing, the chain is taken back and
  rejected. If the kernel runs out of memory half-way through, the rest
  stays staged and is submitted later without its link; each operation
  still completes once. Timeouts keep their `__kernel_timespec` in a
  per-slot array, because a staged entry is prepared at a later kernel
  entry. `unregister` flushes first, so the kernel holds its own file
  reference before the engine closes the descriptor
  (`unregistering_hands_staged_operations_over_first`). A flush that
  leaves entries staged (the kernel took only part of them) reports
  `Busy`, and so does `unregister` (*not pinned*: partial consumption
  cannot be provoked from a test). A link after the
  first may look its file up only when it starts (*unverified*: assumed
  from the kernel's deferred file assignment, not pinned by a test), so
  each chained operation's slot holds the registered descriptor until it
  completes and `unregister` reports `Busy` meanwhile
  (`linked_targets_stay_registered_until_they_run`); the hold is safe
  whichever way the kernel does it.
  An expiring timeout counts as a failure to the kernel and ends its chain
  (`an_expired_timeout_ends_the_chain`). A short read or write ends it too,
  but a short receive does not: without `MSG_WAITALL` the kernel counts it
  as a success (`a_short_receive_does_not_end_the_chain`).
  A `LinkTimeout` (`IORING_OP_LINK_TIMEOUT`) bounds the operation directly
  before it: at the deadline the kernel cancels that operation, which
  reports `Canceled(NoEffect)`, and the link timeout completes with zero
  (`ETIME`); the rest of the chain is cancelled
  (`an_expired_link_timeout_ends_the_chain`). If the operation finishes
  first, the link timeout reports `Canceled(NoEffect)` and the chain goes
  on (`the_chain_goes_on_after_a_bounded_operation_in_time`). A link
  timeout alone, first in a chain or after another one is rejected with
  `InvalidInput` before the kernel sees it
  (`a_link_timeout_must_follow_an_operation`). The kernel arms it only
  once the bounded operation's first attempt returns, so it never fires
  on an opcode io_uring always runs in a worker (`REQ_F_FORCE_ASYNC`): a
  splice from an empty pipe waits there for ever
  (`a_link_timeout_cannot_bound_a_worker`). Such a chain is rejected with
  `Unsupported` (`uring::bounds`, `docs/quirks.md`, "Link timeouts on
  worker-only operations").
  Pool wakeups come through an eventfd watched by a single-shot
  `IORING_OP_POLL_ADD`, re-armed after each wakeup; it references no user
  memory, so tearing down the ring with it pending is harmless.
- **epoll:** one-shot registration per transfer on a duplicate descriptor
  (also for registered targets, so several transfers on one descriptor do not
  collide), then `preadv2`/`pwritev2` with `RWF_NOWAIT` (offset −1 for the
  current position). Files without `RWF_NOWAIT` support fall back to a plain
  read, or a write of at most `PIPE_BUF`. The duplicate is deregistered before
  it is closed. Timers are a deadline queue driving the `epoll_wait` timeout.
- **kqueue:** one-shot `EVFILT_READ`/`EVFILT_WRITE` on a per-transfer
  duplicate descriptor, with the operation's slot in `udata` so an event
  leads straight to its state. Pipe transfers are bounded by the event's reported
  amount, and FreeBSD blocking pipe writes are further capped at `PIPE_BUF`.
  Socket I/O uses `MSG_DONTWAIT`. `EVFILT_TIMER` timers use the slot as identifier (rounded up to
  whole milliseconds, because rustix encodes a duration with a zero
  millisecond part as whole seconds); wakeups are `EVFILT_USER`.
- **IOCP:** serves only handles registered with the engine, because
  associating a handle with a port is permanent. A handle opened for
  synchronous I/O (checked with `NtQueryInformationFile`) is registered
  without association. One `OVERLAPPED` per slot is allocated with the
  driver and reached only through raw pointers; a packet's pointer gives the
  slot, and packets pointing outside the array are ignored. The array is
  freed only when no operation is in flight. End of file and a broken pipe
  read as zero bytes, as on Unix.
- **`CpuBound`** (`rayon` feature): one bounded `crossbeam-channel` of
  results, as many entries as the engine has slots, allocated in
  `Engine::scope`; rayon boxes one job per copy above `INLINE_COPY_MAX`.
- **Blocking pool:** `crossbeam-channel` job and result channels, workers
  spawned with `std::thread::scope` that borrow a per-slot state array and
  the notifier. `Engine::scope` runs its closure only once every spawned
  worker is running. Each reports after setup over a zero-capacity channel,
  so the readiness handshake needs no buffer sized to the requested worker
  count. No worker
  is still starting, or allocating its stacks, once the caller holds the
  engine (`tests/limits.rs` lowers the address-space limit right then).
  Cancelling withdraws a job no worker has started; a running
  job finishes. On Windows the pool runs "current position" transfers only
  on handles opened for synchronous I/O: without an `OVERLAPPED`, Windows
  does not wait for a transfer on an overlapped handle.

### Cookie (`src/cookie.rs`)

64-bit value identifying an operation, packed with `bitbybit`:

| bits | field |
|---|---|
| 0–7 | operation kind |
| 8–23 | slab id (zero; `0xFFFF` marks a driver's own operations) |
| 24–47 | slot index in the in-flight table (typed `u24`) |
| 48–63 | slot generation (stale cookies miss) |

### Errors (`src/error.rs`)

`Error { kind: ErrorKind, os_code }`, mapped from `errno` on Unix and Win32
codes (NTSTATUS via `RtlNtStatusToDosError`) on Windows.
`LimitReached` is a system limit met by an accepted operation, which then
had no effect (decision 37), or met at `submit`, where the operation
comes back rejected and intact: `MemMap`, `VmCommit`, `VmDecommit`,
descriptors (`EMFILE`, `ENFILE`) and locked memory (`SendZeroCopy`,
and `register_slab`, a call rather than an operation).

### Future frontend (`src/task.rs`) and executor integrations

See [Layers](#layers-an-explicit-state-machine-with-async-on-top). `Driver`
borrows an engine through `Rc<RefCell<_>>` and keeps one watch per slot;
`block_on` is a minimal single-future executor for the owning thread.

To integrate with external async runtimes without runtime lock-in, the
engine will expose a primary readiness handle (and cross-thread wakeup via
its `Notifier`), with thin **feature-gated** runtime implementations (for
example `tokio` `LocalSet`/`AsyncFd` and `async-io`/`smol`). Every adapter
keeps the `Engine` shard pinned to one thread (`!Send + !Sync`) and owns no
buffers.

### Planned execution extensions

- **`Inline` and `CpuBound` backends:** `Inline` sits at bit 0 of `Backend`
  for operations proven never to block and to finish in bounded O(1) time
  (verified memory/character devices such as `/dev/null`, `/dev/zero` and
  `/dev/full`, zero-duration no-ops, and small `buf -> buf` copies/SIMD
  below a size threshold). Unbounded-runtime copies, SIMD transforms,
  compression, hashing and userspace crypto route to `CpuBound`, which uses a
  scoped/barriered Rayon pool for parallelizable work and declines/falls back
  to `BlockingPool` for unparallelizable work (such as kernel-space
  `fd -> fd` copies or sequential stream stages).
- **Hardware & offload capabilities (`HardwareCaps`):** probed once at
  `Engine::scope` startup alongside `BackendMask` (CPU SIMD/crypto ISAs such
  as AVX2, AVX-512, NEON, AES-NI, SHA-NI; kernel/NIC offloads such as KTLS
  SW/HW, DMA-heap and RDMA). Crypto and transform nodes select an
  implementation through a startup-resolved dispatch table indexed by
  `(AlgoKind, HardwareCaps)`.
- **Graph / DAG execution (`OpGraph`):** modeled as plain data: a
  topologically ordered node array (edge `u -> v` requires `u < v`, making
  acyclicity O(E) to verify with no heap DFS), explicit dependency edges, and
  graph-owned buffer handoffs inside the engine's slot table. Admission
  reserves every node's slot atomically ("reserve, then commit") or rejects
  the entire graph intact. When lowering a graph, the engine fuses linear
  kernel chains onto `io_uring` `IOSQE_IO_LINK` / `IOSQE_IO_HARDLINK` (with
  registered ids / eager descriptor persistence), and routes parallel
  fan-out branches to I/O backends. An executable `recv_stream_item` node
  claims one receive item and feeds its downstream writes or sends. Repeating a subgraph for an entire stream
  and routing compute branches to `CpuBound` remain open. Cancelling a graph
  cancels in-flight nodes and marks unstarted downstream nodes `Canceled(CancelEffect::NoEffect)`.
- **Unified data-driven crypto, zero-copy and network dispatch:** high-level
  operations (`TlsSend`/`TlsRecv`, `AeadEncrypt`/`AeadDecrypt`, `NetOp` over
  `Tcp`, `Udp` with GSO/GRO, `Quic` and `InfiniBand`/RDMA, plus `buf -> fd`,
  `fd -> fd` and `buf -> buf` zero-copy transfers) and full OS socket-family
  dispatch (`docs/sockets.md`, decision 47: `AF_PACKET`/`AF_XDP`, `AF_CAN`
  raw/FD/XL/ISO-TP/J1939, `AF_NETLINK`, `AF_ROUTE`,
  `AF_BLUETOOTH`/`AF_BTH`, `AF_VSOCK`/`AF_HYPERV`, `AF_IEEE802154`,
  `AF_TIPC`, `AF_SYSTEM`, `AF_NDRV`, and `AF_ALG` as a Linux socket family
  while `Aead*`/`Hash` stay on `CpuBound` RustCrypto crates under decision
  22) share one data model.
  Dispatch consults `(Protocol / Op, BackendMask, HardwareCaps)`: for
  instance, Linux KTLS sockets lower `TlsSend`/`TlsRecv` directly to kernel
  `Send`/`Recv`/`SendZeroCopy`/`Splice`, while hosts or ciphers without KTLS
  lower transparently into a `[Aead <-> Send/Recv]` DAG; QUIC lowers into a
  userspace crypto/state-machine DAG over UDP (or kernel QUIC where
  supported); InfiniBand/RDMA routes to `Backend::RdmaVerbs` over registered
  pinned `MemorySource` slabs.

### Kernel TLS (kTLS), NIC offload and software fallback

Insights from kernel TLS and NIC offloading
([delthas.fr/blog/2023/kernel-tls/](https://delthas.fr/blog/2023/kernel-tls/)):

- **Four-tier data path:**
  1. *Userspace fallback* (every OS, unsupported ciphers or disabled `tls`
     module): read/prepare plaintext in userspace -> userspace AEAD
     (`Inline` or `CpuBound` SIMD) -> encrypted `Send`.
  2. *kTLS software* (Linux `tls` kernel module via `TCP_ULP = "tls"` and
     `setsockopt(SOL_TLS, TLS_TX/TLS_RX)`, or FreeBSD `TCP_TXTLS_ENABLE`/
     `TCP_RXTLS_ENABLE`): userspace writes plaintext to the socket and the
     kernel encrypts on-the-fly during the copy into the socket buffer.
  3. *kTLS hardware / NIC offload* (e.g. `ethtool -K <phys-iface>
     tls-hw-tx-offload on` / `tls-hw-rx-offload on`, configured on physical
     NICs rather than bond interfaces): plaintext passes to the NIC, which
     performs inline AES-GCM in hardware before writing to the wire.
  4. *kTLS + zero-copy (`sendfile` / `splice`):* the kernel moves file pages
     straight to the socket and NIC with no userspace buffer copies and no
     userspace CPU crypto.
- **Handshake and control records remain in userspace:** kTLS offloads only
  symmetric record framing and encryption after handshake completion.
  Userspace still runs the TLS handshake and handles non-application records
  (alerts, key updates, session tickets) via socket control messages
  (`TLS_SET_RECORD_TYPE` / `TLS_GET_RECORD_TYPE` `cmsg`).
- **Independent per-direction capability probing and fallback:** NIC hardware
  offload supports a narrower cipher/version set (commonly AES-GCM-128, with
  AES-GCM-256 and ChaCha20-Poly1305 varying by kernel/NIC) than software
  kTLS, and TX offload may succeed where RX does not. Charon probes host
  support at startup (`HardwareCaps`) and attempts `TLS_TX` / `TLS_RX` per
  socket after handshake:
  - When `TLS_TX` (or `TLS_RX`) succeeds, `TlsSend` (`TlsRecv`) lowers
    directly to kernel `Send`/`SendZeroCopy`/`Splice` (`Recv`); kernel
    counters (`/proc/net/tls_stat`: `TlsTxSw`/`TlsRxSw` vs
    `TlsTxDevice`/`TlsRxDevice`) reflect SW vs NIC offload transparently.
  - When `setsockopt` declines (`ENOPROTOOPT`, `ENOENT`, unsupported cipher,
    or non-kTLS OS), that direction transparently falls back to the
    `[Aead <-> Send/Recv]` DAG on `CpuBound` / `Inline`, keeping connections
    uniform across platforms without failing the session.

### Multishot ops, provided buffer rings and `SO_REUSEADDR`/`SO_REUSEPORT`

- **Separating single-shot `Ticket` from streaming `StreamTicket`:** *(built for `AcceptMultishot` and `RecvMultishot`; `PollMultishot` planned.)* A
  multishot submission (`AcceptMultishot`, `RecvMultishot`, `PollMultishot`)
  produces *N* non-terminal CQEs (`IORING_CQE_F_MORE` set) followed by one
  terminal CQE (`F_MORE` cleared, e.g. `ECANCELED`, `ENOBUFS`, EOF or error).
  The engine keeps the slot live until the terminal CQE arrives, yielding
  intermediate `StreamEvent` items through `next_stream_event` or
  `wait_stream_event`. A waiting graph node can consume the next receive event instead.
- **Provided buffer rings (`IORING_REGISTER_PBUF_RING`):** `RecvMultishot`
  cannot reuse one caller `IoBuf` across concurrent completions; it consumes
  entries from a pre-registered engine buffer ring (`bgid`). Each CQE hands
  out a ring-buffer token (`flags >> 16`) that is returned to the ring only
  when the consumer drops its buffer lease. `ENOBUFS` /
  dropped `F_MORE` triggers an explicit recoverable re-arm once buffers are
  replenished. Future graph stages must preserve receive order when feeding
  downstream crypto or parsing operations.
- **Listeners are set up by charon (`ListenerSetup`; decisions 42 and
  43; `SocketSetup` on `Socket` is built, see "Order from here", step 4):** the options the shard model rests on are typed intents,
  not raw flags, set in the order the kernel requires (before `bind`).
  They are the first fields of `SocketSetup`'s tiers (decision 43,
  `docs/options.md`):
  - `ReuseMode::RestartSafe`: `SO_REUSEADDR` on Unix (`TIME_WAIT`
    rebind); on Windows `SO_EXCLUSIVEADDRUSE` instead, since Windows'
    `SO_REUSEADDR` permits port hijacking.
  - `ReuseMode::SharedPort`: names a result, "every shard's listener
    shares the port *and* the kernel spreads connections across them"
    (plus `RestartSafe`). Linux and DragonFly: `SO_REUSEPORT`. FreeBSD
    12.0+: `SO_REUSEPORT_LB` (plain `SO_REUSEPORT` there shares the port
    without spreading). Windows: one shared `AcceptEx` listener whose
    accepted sockets are distributed across shards (below). macOS and
    other systems: `Unsupported`; their `SO_REUSEPORT` does not spread
    TCP connections, and sharing without spreading is not the result
    the intent names.
  - `Steering` (Linux only; names a mechanism, `Unsupported` elsewhere):
    `IncomingCpu` (`SO_INCOMING_CPU`), or a program attached to the
    group (`SO_ATTACH_REUSEPORT_CBPF`, `SO_ATTACH_REUSEPORT_EBPF`; an
    eBPF program, possibly selecting through a
    `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY`, is loaded by the caller, e.g.
    with aya or libbpf, and handed over as a descriptor; charon loads
    no BPF). Least-loaded steering: the caller's program reads one
    connection counter per shard from an mmap-able BPF array, and each
    engine stores its own count there on every accept and close, with
    no system call per change (decision 43; `docs/options.md`).
- **Socket operations that build a listener:** `Bind` and `Listen`
  join `Socket` and `Accept`, so a listener is built inside the engine:
  `Socket` → options → `Bind` → `Listen`, then `register_as::<Listener>`
  on the socket `Socket` returned (decision 38; a socket registers as a
  listener only once it listens). Both run `Inline`, on every Unix
  primary, where they provably do not block: on an IP socket
  (`getsockname` names `AF_INET` or `AF_INET6`), whose `bind` and
  `listen` take the socket's lock and touch no file system. All non-IP
  socket families (`AF_UNIX` path creation, `AF_XDP` NIC queue attach,
  `AF_ALG` kernel module load, `AF_PACKET`, `AF_CAN`, `AF_NETLINK`,
  `AF_BLUETOOTH`, `AF_VSOCK`, `AF_IEEE802154`, `AF_TIPC`, `AF_NDRV`,
  `AF_SYSTEM`) decline `Inline` under P6 and, with no other route built,
  are rejected as `Unsupported`. `Listen` and `Accept` apply across any
  connection-oriented socket family (`AF_UNIX` stream/seqpacket, `AF_VSOCK`,
  `AF_HYPERV`, `AF_BLUETOOTH`/`AF_BTH`, `AF_TIPC`, `AF_ALG`). `IORING_OP_BIND` and
  `IORING_OP_LISTEN` (Linux 6.11) are planned for those; since `Inline`
  is bit 0, it keeps IP sockets even on io_uring. `Listen` on a
  registered socket is refused (`Unsupported`): it would leave a socket
  registered as `Sequential` listening; listen first, then register.
  `Bind` on one is allowed (`listen_refuses_a_registered_socket`). A failed `bind`
  (`AddressInUse`, `AddressNotAvailable`) or `listen` leaves the socket
  as it was (`NoEffect`). Windows is planned (`bind` and `listen` on a
  socket are synchronous there too).
- **Per-shard multishot `Accept` with `SharedPort`:** because Charon is
  strictly shard-per-thread (`!Send + !Sync`), each shard sets up its
  own `SharedPort` listener and runs its own `AcceptMultishot`
  (optionally installing accepted sockets straight into
  `IORING_REGISTER_FILES` via `IORING_FILE_INDEX_ALLOC` when mixed-backend
  fallback is not needed). Zero cross-thread fd passing is required. To
  handle the reuse group's operational edge cases:
  - Set up all shard listeners before advertising readiness.
  - Drain before closing: stop the shard's `AcceptMultishot`, accept
    what is queued, then close. Connections the kernel queues on the
    closing listener in between are reset, unless the system enables
    `net.ipv4.tcp_migrate_req` (Linux 5.14), which moves them to
    another listener of the group. That sysctl is system-wide, so
    charon reads it and reports it, and never sets it.
  - Cancel/pause `AcceptMultishot` on a shard when its `Engine::capacity`
    reaches high water (and pair with `Steering` where supported) to
    limit connection skew across shards.
- **Software fallback:** the engine re-arms one single-shot request per
  stream on primaries supporting `Accept` or `Recv`. Receives lease a
  buffer from the preallocated userspace pool. Both operations are wired
  on epoll and kqueue. IOCP implements single-shot receive for registered,
  port-associated handles. Windows socket registration and `AcceptEx`
  remain open, including shared-listener distribution across shards.

### Novel kernel services and software fallbacks

Every kernel acceleration is probed at startup (`BackendMask`, `HardwareCaps`)
or socket setup and paired with a deterministic software fallback:

| Kernel service | Native path | Software fallback |
|---|---|---|
| kTLS + NIC TLS offload | `TCP_ULP`/`TLS_TX`/`TLS_RX`, `ethtool` HW offload | `[Aead <-> Send/Recv]` DAG on `CpuBound` / `Inline` (per direction) |
| `io_uring` multishot + `PBUF_RING` | `ACCEPT_MULTISHOT`, `RECV_MULTISHOT`, `POLL_MULTISHOT` | Re-arming single-shot stream slot + userspace buffer ring |
| Fixed files & pinned buffers | `IORING_REGISTER_FILES`/`BUFFERS`, `RIO`, `IoRing` | Engine `Arc<OwnedDescriptor>` (`Registered<'e, K>`) + `Heap` `IoBuf` |
| Zero-copy socket I/O & GSO/GRO | `SEND_ZC` (`F_NOTIF`), `RECV_ZC`, `UDP_SEGMENT`/`UDP_GRO` | None for `SendZeroCopy`/`RecvZeroCopy`, which name the mechanism (`Unsupported`; a copying path only as a T1 opt-in, decision 27); GSO/GRO: regular `SendMsg`/`RecvMsg` or chunked DAG |
| In-kernel `fd -> fd` copy | `sendfile`, `splice`, `tee`, `copy_file_range`, `TransmitFile` | `CpuBound` -> `BlockingPool` bounded copy / `[Read -> Write]` DAG |
| Async prefault & timers | `IORING_OP_MADVISE`, `IORING_OP_TIMEOUT`/`LINK_TIMEOUT` | `BlockingPool` `madvise`, `timers.rs` deadline queue |
| Virtual/device memory & sparse bind | `mmap`/`mprotect`, `dma-buf`, Vulkan sparse bind, `VirtualAlloc` | `BlockingPool` commit/map/flush, `Inline` metadata sub-alloc |
| Signal & futex completions | `signalfd` / `EVFILT_SIGNAL`, `IORING_OP_FUTEX_*` | Console/signal handler -> `Notifier`, `BlockingPool` / channel |
| Kernel-bypass & QUIC | `RdmaVerbs` / `AF_XDP` (UMEM rings) / `AF_PACKET` (`PACKET_MMAP`/`TPACKET_V3`) | Kernel TCP/UDP + userspace QUIC/crypto DAG on `CpuBound`; no copying fallback for `AF_XDP`/`PACKET_MMAP` without a T1 opt-in |
| Non-IP & raw socket families | Native per OS (`docs/sockets.md`: `AF_UNIX`, `AF_CAN`, `AF_NETLINK`, `AF_ROUTE`, `AF_BLUETOOTH`/`AF_BTH`, `AF_VSOCK`/`AF_HYPERV`, `AF_IEEE802154`, `AF_TIPC`, `AF_ALG`, `AF_SYSTEM`, `AF_NDRV`) | None: compile-gated in tiers 2–3 or `Unsupported` where absent (e.g. Windows `AF_UNIX` `SOCK_DGRAM`), never emulated over non-socket interfaces (`/dev/bpf*`, STREAMS `DLPI`) (P10) |

### Async virtual and device memory management

Complementary to `MemAdvise` (`IORING_OP_MADVISE` prefault and pageout hints),
Charon models virtual and device memory management on Vulkan's separation of
allocator metadata from backing memory:

- **Decoupled allocator state (`ExternalAllocator` / `RegionId`):** all
  sub-allocation bookkeeping (TLSF / offset-allocator free lists, virtual
  page-table / sparse-binding state, alignment and generation counters) lives
  purely in host CPU structures and never reads, writes or stores headers
  inside the managed memory. Sub-allocating or returning a disjoint slice
  `(RegionId, offset, len)` is O(1) CPU work (`Inline`) and never faults on
  uncommitted or device-local memory.
- **CPU access as a compile-time capability (`CpuAccessible`):** *(done:
  `KernelSource` below `MemorySource`, decision 31.)* No backend forms a
  slice over an in-flight buffer: the Unix transfers pass the address to
  `libc` (`read`, `pread`, `write`, `pwrite`, `preadv2`, `pwritev2`,
  `recv`, `send`), io_uring and IOCP to the kernel. So `IoBuf` and the
  engine need only `KernelSource`. `MemorySource: KernelSource` adds
  mapped, initialised, exclusive memory; `CpuAccessible: MemorySource`
  adds plain loads and stores, and gates `as_slice`, `as_mut_slice`,
  `capacity_mut` and `fill_from` (`compile_fail,E0599` in `buf.rs`, one
  per level). Memory reached through a descriptor (`memfd`, exported
  `dma-buf`) is a `HandleSource` (decision 34); device memory with no
  descriptor (an unexported Vulkan `VkDeviceMemory`) stays
  `OpaqueSource` only (decision 33):
  buffers backed by non-CPU-accessible or currently `Unmapped` / `Unbound`
  memory expose **no** `as_slice`/`as_mut_slice` methods at compile time,
  preventing CPU faults on VRAM, unmapped DMA slabs or uncommitted ranges.
- **Complementary async memory ops:**
  - *Virtual & sparse lifecycle:* *(commit and decommit done, decision
    30.)* A `Reservation` (`src/vm.rs`) is reserved before the scope
    (`mmap` with `PROT_NONE`, `VirtualAlloc` `MEM_RESERVE`) and released
    by dropping it, like a slab; `Engine::register_reservation` borrows
    it and returns a generation-checked `VmId<'e>`, branded with the
    engine (decision 46). `VmCommit` / `VmDecommit`
    change its granules on the pool (`mprotect` + `MADV_POPULATE_WRITE`,
    Q6; `mprotect` + `MADV_DONTNEED`; `VirtualAlloc` `MEM_COMMIT` /
    `VirtualFree` `MEM_DECOMMIT`), with each granule's state (reserved,
    changing, backed, taken, poisoned) in host memory, and
    `Reservation::take` lends a backed granule as a `VmSlice` buffer.
    A reservation's access (`Reservation<A>`, `VmSlice<'r, A>`;
    decision 36) says what user code may do with its memory. `MemMap` /
    `MemUnmap` (Linux pool) map a file shared into reserved granules of
    a `KernelOnly` reservation and take it out again. *Open:* sparse
    handles, and `VmBindSparse` / `VmUnbindSparse`
    (binding physical/DMA-heap/Vulkan backing chunks onto sparse sub-ranges).
  - *Residency & paging (`MemAdvise`):* `IORING_OP_MADVISE`
    (`MADV_POPULATE_READ`/`WRITE` prefault, `MADV_HUGEPAGE`, `MADV_COLLAPSE`,
    `MADV_DONTNEED`, `MADV_COLD`, `MADV_PAGEOUT`), falling back to
    `BlockingPool` where `io_uring` lacks the opcode.
  - *Folio-aligned backing granules (`GranuleOrder`):* `struct folio` itself
    is kernel-internal, so Charon exposes power-of-two aligned extent orders
    (`2^order * base_page`, e.g. 4 KiB, 64 KiB mTHP, 2 MiB PMD) in the
    external allocator rather than a literal `Folio` OS type. Aligning
    `VmCommit`, `VmDecommit`, `VmBindSparse` and `MemAdvise` to `GranuleOrder`
    keeps host metadata compact, avoids accidental partial-folio splits on
    `MADV_DONTNEED`, lets the kernel materialize large folios (`MADV_HUGEPAGE`/
    `MADV_COLLAPSE`), and collapses scatter-gather segments for
    `IORING_REGISTER_BUFFERS`, `O_DIRECT`, `SendZeroCopy`/`RecvZeroCopy`,
    `IORING_REGISTER_PBUF_RING`, RDMA MRs and `splice`/`sendfile` pipelines.
  - *Host mapping & non-coherent cache sync:* `MemMap` / `MemUnmap`
    (file mappings into a reservation and the read-only view of a
    sealed memfd are done, decisions 36 and 35; *open:* `HostVisible` /
    `dma-buf` memory) and
    `MemFlush` / `MemInvalidate` for non-coherent device memory.
- **DAG composition:** memory ops sit directly inside `OpGraph` alongside I/O
  and compute nodes—for example `[VmCommit / VmBindSparse -> MemAdvise(prefault)
  -> Read / RecvZeroCopy -> MemFlush -> DeviceTransfer -> VmDecommit /
  MADV_DONTNEED]`—keeping slice ownership inside the engine until the
  terminal completion returns the slice to the external allocator.

## Verification

| What | How | Where it runs |
|---|---|---|
| Engine and futures | File and pipe I/O, graph ordering and cancellation, socket registration and connection, descriptor lifetime, wakeups, timers and future mapping on each applicable primary | Linux, macOS and FreeBSD |
| Linux-specific engine operations | io_uring, epoll and pool-only | Linux |
| System limits | Open rejection, retries and socket setup cleanup at `RLIMIT_NOFILE`. Short writes or refusal, retry and child signal disposition at `RLIMIT_FSIZE` | Linux, macOS and FreeBSD |
| Races | Stress loops for pool wakeups and cancel-versus-start | Linux, macOS and FreeBSD |
| Kernel claims soundness depends on | `target_may_be_closed_once_submitted` and similar | Linux, macOS and FreeBSD |
| Type-level rules | `compile_fail` doctests with error codes | Linux and macOS |
| Table shape | `const` assertions; pinned unroutable sets per active set | Build |
| `unsafe` outside syscalls | `cargo +nightly miri test --lib` | Linux and macOS |
| Cookies, slot table, slab offsets, metadata buffer, numeric helpers | Kani proofs for every input within stated bounds (`docs/verification.md`) | Linux, `cargo kani --lib` |
| kqueue timers and signals | Timer cancellation, slot reuse and process-directed signals. macOS also checks thread-directed signals while waiting | macOS and FreeBSD |
| Intel macOS, x86-64 FreeBSD, IOCP, Windows pool | Type-checked and linted (`cargo check-targets`) | Not executed |

## Not built yet

Four leaf modules exist but nothing calls them yet: the user allows
unwired modules where they let agents work on separate leaves in
parallel (journal `COMPLETION-ENGINE:0096`, overriding 0078). Each says
so in its `dead_code` reasons and its row in `AGENTS.md`.

- **The rest of decision 38:** offsets only on `Seekable`, by type, for
  `Read` and `Write` themselves (`Transfer` has them); copying adapters
  behind features;
  registering Windows sockets (a descriptor type that closes with
  `closesocket`); `Statx` of an open file that is not a directory
  (`AT_EMPTY_PATH` on it, ruled out by `DirectoryDescriptor`).
- **The rest of `Transfer` (decision 39):** the routes through a bounce
  buffer (with its budget sized in `Engine::scope`) or a pipe pair, and
  their partial-with-loss outcome; buffer to buffer on `CpuBound`
  (step 7 stage 3; `Inline` and the pool copy today); transfers in
  chains. Data ports and planning (decisions 40, 41).
- **Bundled hand-over (decision 46):** an operation and the registered
  descriptors it names in one parcel, which adopt registers before it
  re-brands the operation. Descriptors and operations that name none
  move apart today (`parcel::Descriptor`, `parcel::Operation`).
- **Hard links and engine-side linking:** `IOSQE_IO_HARDLINK`, and chains
  on primaries other than io_uring (they arrive with `OpGraph`).
- **`Inline` for `buf -> buf` work:** small copies/SIMD under the size
  threshold, once those operations exist.
- **`CpuBound` backend:** Rayon execution, barriered inside the engine's
  teardown, for parallelizable unbounded-runtime work: large `buf -> buf`
  copies (built, step 7), SIMD transforms, hashing and userspace
  AEAD/TLS/QUIC (planned), falling back to `BlockingPool` for
  unparallelizable work or when the `rayon` feature is off.
- **Hardware & offload probing (`HardwareCaps`):** the probe
  (`src/caps.rs`): CPU SIMD/crypto ISAs, Linux kTLS (a `TCP_ULP "tls"`
  attempt), DMA heaps (a heap opens) and RDMA. The first `Engine::scope`
  of a process takes it and the `ProcessControlBlock` keeps the result,
  which every engine reports (`Engine::hardware_caps`); nothing inside
  charon reads it yet (build order, "Order from here", step 7). Hardware
  kTLS offload is per socket and has no start-up flag.
- **Graph / DAG execution layer:** the planning model exists
  (`src/graph.rs`, unwired): branded builder, sealed ports, the `const`
  rewrite table with Kani proofs, kTLS per descriptor, fused outcomes per
  role. Its nodes carry no operands yet, so nothing runs. Still to come:
  operands (`Transfer`, decision 39), atomic slot reservation, internal
  buffer handoff, long-running / multishot stages and lowering.
- **Socket setup and listener steering (decision 43):** `SocketSetup`
  rides on `Socket` (Unix, `Inline`); still to come: `AcceptSetup` and
  `ConnectSetup` on `Accept` and `Connect`, `SetOption`, the eBPF
  socket-array insert after `Listen` and the load counter (refused
  `Unsupported` until then), Windows, and the io_uring `IORING_OP_BIND`
  and `IORING_OP_LISTEN` routes.
- **All socket families, socket types and message I/O (`docs/sockets.md`,
  decisions 47 and 48):** tiered `SocketDomain`, `SocketType` (`Stream`,
  `Datagram`, `SeqPacket`, `Raw`, `Rdm`), `SocketProtocol` and
  `SocketAddress` pairings across Linux, macOS, Windows, the four BSDs
  and Solaris/illumos; `SendMsg`/`RecvMsg`/`SendMsgZeroCopy` with typed
  `cmsg` (`SCM_RIGHTS`, `SO_TIMESTAMPING`, `SO_TXTIME`/`SCM_TXTIME`,
  `AF_ALG`); dedicated `SendHandles`/`RecvHandles` (`HandleBuf`,
  `HandleSource` buffer passing, Unix `SCM_RIGHTS` over
  `IORING_OP_SENDMSG`/`IORING_OP_RECVMSG` and readiness drivers, Windows
  `WSADuplicateSocketW`/`DuplicateHandle`, and Tier 3 `pidfd_getfd` and
  macOS Mach ports); `GetSockName`/`GetPeerName` and peer-address return on
  `Accept`; `AF_XDP` UMEM and `PACKET_MMAP`/`TPACKET_V3` rings over
  `Slab`/`Reservation`; Windows `OwnedSocket` registration in
  `OwnedDescriptor` for all Winsock families; OpenBSD/NetBSD and
  Solaris/illumos socket drivers.
- **`RawFcntl` (decision 44):** the closed command table and its guards
  exist (`src/sys/fcntl.rs`, unwired); the operation does not.
- **Unified crypto, zero-copy and protocol ops:** `Tls*` (KTLS offload with
  userspace AEAD DAG fallback), `buf -> fd` / `fd -> fd` / `buf -> buf`
  zero-copy transfers, and protocol-dispatched `NetOp` (`Tcp`, `Udp` with
  GSO/GRO, `Quic`, `InfiniBand`/RDMA).
- **Registered memory:** *(io_uring done; see build item 6.)* Still to
  come: CMA (`/dev/dma_heap`) slabs, `RIORegisterBuffer` and
  `BuildIoRingRegisterBuffers` on Windows, RDMA memory regions. macOS has
  no equivalent. Fixed transfers are a hypothesis about this workload
  until benchmarked here; plain `Read`/`Write` on `Heap` stays the
  baseline.
- **Kernel fixed-file table:** *(done for io_uring.)* The ring reserves a
  sparse table (`IORING_REGISTER_FILES2` + `IORING_RSRC_REGISTER_SPARSE`,
  Linux 5.19) as large as the engine's file table at setup. `register`
  puts the descriptor at its id's index (`IORING_REGISTER_FILES_UPDATE`)
  and records `Attachment::Fixed`; operations on it carry
  `IOSQE_FIXED_FILE`. `unregister` empties the entry before handing the
  descriptor back, and fails, leaving it registered, if the kernel refuses
  (`unregistering_releases_the_kernels_reference`). A kernel without the
  sparse table falls back to descriptor numbers (`Attachment::Plain`,
  `io_uring_without_a_fixed_table_uses_descriptor_numbers`). One-shot
  operations hold no registration: their entry may be emptied and reused
  while they are pending, and the kernel keeps the file they started with
  (`a_pending_operation_keeps_its_file_when_the_slot_is_reused`). Other
  primaries keep using the engine's descriptor.
- **Signals as completions:** `SignalWait` on io_uring, epoll, kqueue
  and IOCP is done. On Linux
  a `SignalBuf` holds a non-blocking signalfd for a `SignalSet` and the
  128-byte record, read through charon's own integer layout. The caller
  blocks the signals on the main thread before any other thread starts
  (`ProcessControlBlock::block_signals`); charon checks the submitting thread
  and offers no fault or uncatchable signal (`docs/quirks.md`). Real-time
  signals are offsets from `SIGRTMIN()` (`RealtimeSignal`, up to 64, the
  set a `u32` and a `u64` bit set), checked against `SIGRTMAX()` where they
  are used; they queue, and `SignalInfo::value` reports the `sigqueue`
  value. `SignalInfo::origin` (sender, code, value) is `None` where the
  kernel does not report it. On kqueue, `EVFILT_SIGNAL` only observes a
  signal, so one registration per signal, counted over the waits for it,
  wakes the waits, which take the signal with a zero-timeout
  `sigtimedwait` (FreeBSD, DragonFly), checked again at submit for one
  already pending. Apple systems lack `sigtimedwait`; the
  `SIGNAL_WAIT_MAY_BLOCK` opt-in (Q2, T1, P6) takes it with `sigpending`
  and `sigwait`, and the wait is refused without it. On Windows console
  control events stand for signals (Ctrl-C `Interrupt`, Ctrl-Break
  `Quit`, close `Hangup`, log-off and shutdown `Terminate`): one
  process-wide console handler, installed by `block_signals`, marks a
  signal pending (atomically, in the `ProcessControlBlock`) and posts to
  the port of each engine with a wait in flight, read under an `RwLock`
  the engine takes for writing to remove its port before it closes
  (loom-modelled); the IOCP driver takes the signal on the engine
  thread. Close and shutdown end the process anyway (log-off, which only
  services get, is reported and left to the default), so a wait for them
  needs `CONSOLE_END_NOTIFY_ONLY` (Q3, T1, P10); Ctrl-C can be disabled
  in ways the process cannot see, so a wait for it needs
  `CONSOLE_INTERRUPT_MAY_NEVER_COME` (Q4, T1, P10). The blocked set is a
  process-wide atomic word that only grows. kqueue and IOCP
  are type-checked only.
- **Name lookups:** `ResolveDns` on the Unix pool is done, behind
  `DNS_MAY_BLOCK` (Q5, T1, P8): the system resolver (`getaddrinfo`,
  through `libc`, so its errors keep their meaning) may wait without
  bound and cannot be stopped once running. Results go to an `AddrBuf`
  the caller builds and reuses: a `heapless` list of up to 16 addresses
  behind a stable pointer (the slot's `Held` moves), with the count
  found, so truncation is reported. On IOCP, `ResolveDns` is native,
  through `GetAddrInfoExW`'s own asynchronous lookups (Windows 8 and
  later). Windows cannot complete one through a port, only by an event or
  a completion routine with no context argument, so each slot has a
  lookup record (allocated with the driver, see "Memory") that begins with
  the `OVERLAPPED`; the routine, on a Winsock thread, posts the record's
  packet with Winsock's error as the byte count, through its own
  duplicate of the port, so a routine that outlives a leaking teardown
  posts to an open handle. A lookup that ends at once runs no routine
  and is reported directly. Cancel is `GetAddrInfoExCancel`, called at
  most once and never once an atomic flag the routine sets is seen set;
  Windows then runs the routine at once with `WSA_E_CANCELLED`, even
  where a provider keeps working underneath. *Unverified:* the routine
  can run between the check and the call. Windows documents
  `WSA_INVALID_HANDLE` for a completed lookup, but not whether the
  handle's value can meanwhile be reused by another lookup, which the
  late cancel would then end; whether that keeps the route native is
  an open decision, deferred until charon runs on Windows. Winsock is
  started on the first lookup, or on the first registration of a pipe
  (asking whether a handle is a socket needs it), and never cleaned up,
  a flag in the `ProcessControlBlock`.
  Hosts go to Windows as UTF-16 of at most 255 units (a DNS name has 253
  characters); longer, or not UTF-8, is `InvalidInput`. `NS_ALL` asks
  every namespace provider and merges their answers, so the same address
  can come back more than once, and is counted each time.
  Type-checked only.
- **More operations:** `RecvZeroCopy`, and the rest of `SyscallOpKind`
  (build order item 7).
- **More drivers:** RIO and IoRing on Windows, FreeBSD kernel AIO, `libaio`,
  and `RdmaVerbs` for InfiniBand/RDMA. Combining RIO, IoRing and IOCP needs
  one operation registry with separate registration identities.
- **Executor integrations:** primary readiness handle and feature-gated
  adapters for common runtimes (`tokio`, `async-io`/`smol`).
- **Asynchronous virtual/device memory ops** (`MemAdvise`, `VmCommit`,
  `VmDecommit`, and `MemMap`/`MemUnmap` of a file into a `KernelOnly`
  reservation, or of a sealed memfd into a `ReadOnly` one, on Linux are
  done): Vulkan-style decoupled allocator
  state (`RegionId`), `VmBindSparse`, `VmDecommit` on the kqueue
  systems, `MemMap`/`MemUnmap` elsewhere, and `MemFlush`/`MemInvalidate`,
  built on `KernelSource` (decision 31: a read-only CPU view of a sealed
  memfd Native, done (decision 35); a CPU view of any other file T2, done: `vm::Vouch`, decision 45).

## Build order

Each phase unlocks the next without breaking earlier invariants:

1. **Outcome semantics & wakeup foundations:**
   1. *(Done.)* Add `TerminalOutcome` (`Completed`, `Canceled(CancelEffect)`,
      `Failed { error, effect }`). Needed before zero-copy and DAGs so partial
      effects and cancel-before-start have an explicit contract.
   2. *(Done.)* Enforce explicit registration for Windows pipes/sockets and add
      cross-thread wakeup to `Primary`/`Notifier` (unblocks `block_on` and
      runtime hooks). Registration was already enforced: IOCP declines
      unregistered handles and the pool takes disk handles only. The wakeup
      is `Remote` / `Engine::wait_or_wake`.
   3. *(Done.)* Implement `Backend::Inline` (bit 0) with conservative
      boundedness checks and immediate ready-queue completion.
   4. *(Done.)* Separate staging from flushing (`queue`/`flush`; the batch is
      repeated `queue` calls) for `'static` or registered targets,
      plus `io_uring` `IOSQE_IO_LINK` (`submit_chain`).
2. **Registered resources & core syscall coverage:**
   5. *(Done.)* Wire `Engine::register` into `io_uring` `IORING_REGISTER_FILES`
      (sparse fixed-file table).
   6. Registered memory, in parts:
      - *(Done.)* Split `CpuAccessible` from `MemorySource` (user access
        only), and `KernelSource` below both (decision 31): no backend
        forms a reference to in-flight memory.
      - *(Done.)* Slabs (`slab.rs`): base or `MAP_HUGETLB` pages, granules
        handed out as `SlabSlice`s with host-side, generation-checked
        metadata (`RegionId`), pinned per engine with
        `IORING_REGISTER_BUFFERS_UPDATE` into a sparse table. Reads and
        writes into pinned slabs lower to `READ_FIXED`/`WRITE_FIXED`
        (Design decision 24).
      - *Open:* DMA-heap slabs (`/dev/dma_heap`; not accessible to the
        test user here, so not built untested), opaque/device regions that
        are a `KernelSource` or `MemorySource` without `CpuAccessible`, and variable-size
        sub-allocation within a slab.
      - *Moved to item 15:* `RIORegisterBuffer` and
        `BuildIoRingRegisterBuffers`, which need the RIO and IoRing drivers.
   7. Implement remaining `SyscallOpKind` operations (*done:* `Send`/`Recv`
      on connected sockets, with `ErrorKind::BrokenPipe`; `Socket`/`Accept`/
      `Connect`/`Shutdown` on Unix, with the `Connection*` and
      `NotConnected` error kinds; *open there:* IOCP `AcceptEx`/`ConnectEx`,
      Windows `OwnedSocket` registration, non-IP `SocketDomain`/`SocketType`/
      `SocketAddress`, `SendMsg`/`RecvMsg`/`SendMsgZeroCopy` with typed
      `cmsg`, `SendHandles`/`RecvHandles` (`HandleBuf`, `HandleSource`),
      `GetSockName`/`GetPeerName`, returning the peer address; `MkdirAt`/
      `UnlinkAt`/`RenameAt` on Unix with `KernelPath`, per-slot directory
      holds in io_uring, and the `AlreadyExists`, `NotADirectory`,
      `IsADirectory` and `DirectoryNotEmpty` error kinds; `OpenAt` and
      `Close` on Unix; `Statx` on Linux; *open there:* Windows, `Statx`
      elsewhere; `Fallocate` on Linux; `Splice`/`Tee` on io_uring, *open
      there:* an epoll driver that waits on both ends; `SendZeroCopy` on
      io_uring, absorbing `IORING_CQE_F_NOTIF` in the driver, *open
      there:* registered buffers and `IORING_SEND_ZC_REPORT_USAGE`;
      `CopyFileRange` on the Linux pool, with `ErrorKind::CrossesDevices`,
      *open there:* FreeBSD; `MemAdvise` on io_uring and the Linux pool, and `WillNeed` on the kqueue pools,
      *open there:* `MADV_COLLAPSE`, other systems; `LinkTimeout` on
      io_uring, *open there:* a deadline for worker-only operations, timers
      on the other primaries; `SignalWait` on io_uring, epoll, kqueue
      (Apple behind Q2) and IOCP (console close, log-off and shutdown
      behind Q3, Ctrl-C behind Q4); `ResolveDns` on the Unix pool (behind
      Q5) and IOCP (type-checked only; its tier is an open decision);
      `VmCommit`/`VmDecommit` on the Linux and Windows pools (commits
      populate by default; lazy behind Q6, the only commit on the kqueue
      pools), with `ErrorKind::OutOfMemory`, *open there:* decommit on
      the kqueue systems); `MemMap`/`MemUnmap` of a file into a
      `KernelOnly` reservation, of a sealed memfd into a `ReadOnly`
      one, and of any regular file into a CPU view on the caller's
      `vm::Vouch` (T2), on the Linux pool (decisions 36, 35, 45),
      *open there:* other
      systems: `RecvZeroCopy`.
3. **Compute backend & hardware probing:**
   8. Add `HardwareCaps` startup probing (SIMD/crypto ISAs, kTLS,
      DMA heaps, RDMA). *Done:* taken once per process in `Engine::scope`,
      kept by the `ProcessControlBlock`, reported by
      `Engine::hardware_caps` (step 7, stage 1).
   9. *(Done, step 7 stage 3.)* Add `Backend::CpuBound` (barriered Rayon
      pool + `BlockingPool` fallback for unparallelizable work) and
      size-threshold routing between `Inline` and `CpuBound`.
4. **Graph / DAG execution layer:**
   10. *(Slices 1–3 of step 6 done: `OpGraph` / `OpBuilder` support
       standalone `SyscallOp`s and typed graph-owned intermediate buffer
       handoff (`read_seekable`, `recv_sequential`,
       `recv_sequential_after_stream`, `write_seekable`, `send_sequential`,
       `send_sequential_after_stream`, `GraphOp`, `Done::Handoff`), two-step
       `Transfer` bounce lowering (`Config::handoff_buffers`, `src/bounce.rs`),
       `Shape::plan_for_engine` wired at `Engine::submit_graph` with
       `Engine::plan_caps()` (zero-buffer `CopyFileRange` and pipe-eligible
       `Splice` fusion across 6 `REWRITE_RULES` mapped back 1-to-1 via
       `map_fused_outcome`), and automatic `IOSQE_IO_LINK` lowering for
       eligible linear chains on `io_uring` (`Progress::link_chain`);
       decisions 21, 39, 40, 41.)* Wire device-memory / sparse-binding
       sequences (`VmBindSparse`, `MemFlush`, `MemInvalidate`).
   11. Standalone accept and receive streams are built, including native
       io_uring multishot, provided buffers and single-shot re-arming as
       described under “Software fallback”. Unix IP listener setup is built
       (step 4 below). One-item receive graph nodes are built (step 6 below).
5. **Crypto, KTLS & protocol dispatch (built on DAGs):**
   12. Add unified `Tls*` / `Aead*` / `Hash` ops: Linux/FreeBSD KTLS TX/RX
       offload (with `cmsg` record-type handling) and transparent per-direction
       `[Aead <-> Send/Recv]` DAG fallback on `CpuBound` / `Inline`.
   13. Add high-level `NetOp` protocol dispatch (`Tcp`, `Udp` GSO/GRO,
       userspace `Quic` DAG over UDP, and optional `InfiniBand`/RDMA
       `RdmaVerbs` over pinned `MemorySource` slabs) and full OS
       socket-family dispatch (`AF_PACKET`, `AF_XDP`, `AF_CAN`, `AF_NETLINK`,
       `AF_BLUETOOTH`/`AF_BTH`, `AF_VSOCK`/`AF_HYPERV`, `AF_IEEE802154`,
       `AF_TIPC`, `AF_ALG`, `AF_ROUTE`, `AF_SYSTEM`, `AF_NDRV`;
       `docs/sockets.md`, decision 47).
6. **Executor adapters & additional OS drivers:**
   14. Expose the primary readiness handle and ship feature-gated runtime
       integrations (`tokio`, `async-io`/`smol`) over the stabilised
       engine/DAG API.
   15. Add Windows `IoRing`/`RIO` (with `RIORegisterBuffer` and
       `BuildIoRingRegisterBuffers` for slabs), Linux `AF_XDP`, FreeBSD
       `BsdKernelAio`, OpenBSD/NetBSD kqueue (self-pipe notifier where
       `EVFILT_USER` is absent), Solaris/illumos (`SolarisEventPorts`,
       `SolarisDevPoll`) and `libaio` drivers.

### Order from here

Adopted by the user on 2026-11-19 (journal `COMPLETION-ENGINE:0096`).
It places decisions 37–46 among the items above, each step after what
it needs:

1. *(Done.)* Decision 37, limits as refusals, including `SIGXFSZ`
   through `ProcessControlBlock::ignore_file_size_signal`.
2. *(Done.)* The leaf modules fixed and committed unwired: `caps`
   (item 8), the `graph` model (10, decisions 40 and 41), `options`
   (decision 43) and the `fcntl` table (decision 44).
3. *(Done, branch `feature/registered-resources`.)* Decision 38,
   registered resources (`Registered<'e, K>`, ownership taken at
   registration): branded typed ids, classification, `register_as`,
   directories, the blocking mode. Offsets by type move to item 5. It comes first because graph edges that hand
   descriptors along (40), listener steering (the listener's descriptor)
   and `RawFcntl` (44 guards engine-owned descriptors) all rest on it.

3a. *(Done, branch `feature/engine-handoff`, stacked on
   `feature/registered-resources`.)* `Ticket` and `VmId` branded with
   the engine's `'e`, each in a commit of its own: a foreign ticket
   cancelled another engine's operation (decision 46, prerequisite).

3b. Hand-over between engines (decision 46): `Parcel`,
   `Engine::detach` and `Engine::adopt` for unsubmitted operations and
   registered descriptors, the mode count held across the move.
   *(Done: `parcel::Descriptor`, `parcel::Operation`; an operation
   bundled with its descriptors is deferred.)* It
   follows 3 because a registered descriptor is what it moves, and
   comes before 4 so that a listener can be moved once it is built.

4. *(Done, branch `feature/socket-setup`.)* `Bind`, `Listen` and
   `SocketSetup` (the front of item 11, decisions 42 and 43), which
   wire `options.rs`. No new option types before these consume the
   existing ones. `Bind` and `Listen` run `Inline` on IP sockets on
   Unix; `Socket` carries `Option<&SocketSetup>`, which `Inline`
   applies during `submit`, closing the socket and rejecting the
   operation if it fails. *Deferred:* the eBPF socket-array insert and
   load counter (refused), `AcceptSetup`/`ConnectSetup`, Windows, the
   io_uring opcodes.
5. *(Done in part, branch `feature/transfer`, stacked on
   `feature/socket-setup`.)* `Transfer` (decision 39): the operands
   graph nodes need. The single-request cells run; the two-step cells
   (bounce buffer, pipe pair) and buffer to buffer were `Unsupported`
   until steps 6 and 7 (ruled "Single-step now", "Registered only",
   "Planned for now", journal `COMPLETION-ENGINE:0129`).
6. *(Done.)* Executable `OpGraph` (items 10 and 11, decisions 40 and 41), kTLS
   per descriptor as modelled. In four slices (ruled, journal
   `COMPLETION-ENGINE:0133`): ordered execution on every primary
   *(done)*; graph-owned buffer handoff and two-step `Transfer` bounce
   cells *(done)*; `Shape::plan` wired with `IOSQE_IO_LINK` lowering on
   io_uring *(done)*; standalone multishot accept and receive *(done)*.
   `OpBuilder::recv_stream_item` takes one event from a running receive
   stream. Its graph holds the ring or pool buffer until the last consumer
   ends. One node at a time can wait on a stream. EOF skips its dependents,
   while an empty datagram runs them. Canceling the waiter leaves the stream
   armed. **Next:** schedule repeated downstream work with bounded concurrency
   and per-stream ordering (ruled, journal `COMPLETION-ENGINE:0145`;
   defaults within it, `COMPLETION-ENGINE:0146`; branch
   `feature/stream-graph-repeat`):
   - *API.* `RepeatGraph::build(&stream, in_flight, |item, b| ..)`
     records a per-item template; the engine runs it for each item until
     the stream ends. `in_flight` is a `NonZero<usize>` of at most
     `MAX_REPEAT_IN_FLIGHT` (64, a bit per lane). The template holds the
     stream item, `RepeatBuilder::send_sequential` sinks to registered
     `Sequential` targets and ordering through their `after` edges. The
     builder exposes only those nodes, so no caller buffer and no
     `write_seekable` (a fixed offset would be overwritten by every item)
     can enter it; a template without sinks consumes and drops each item.
     *Deviation from ruling `0145` item 1* (stage 2, journal
     `COMPLETION-ENGINE:0151`; overridable): a repeater is its own
     submission, not an `OpBuilder` node, because `submit_graph` returns
     one ticket per node, each ending once, while a repeater has one
     ticket with many item events; mixing it into a larger graph raises
     questions no ruling answers. The behaviour ruled is unchanged.
   - *Instances.* Each claimed item gets a fresh graph record built from
     the template; no node ever runs twice, so the `Progress` proofs hold
     unchanged.
   - *Admission.* *(done)* Admitting reserves `in_flight` ×
     template size slots and `in_flight` graph records (`Slots::reserve`:
     ordinary inserts leave reserved slots alone, and the completion-queue
     check counts them as in flight) and one repeater record
     (`Config::repeaters`, default 4, about 8.6 KiB each allocated up front: the template is kept as its shape and sink descriptors, next to each lane's state; zero disables repeaters), so a running repeater
     is never `Busy`. It claims its stream: no other graph node may wait
     on it (refused at submit, and at start for a node submitted earlier)
     and the stream event API skips its events, which wait in order for
     the repeater. Refusals leave everything unchanged and come in phases:
     `InvalidInput` for more lanes than `Config::stream_buffers` (each item
     in flight holds one); then the template's own checks, as for
     `submit_graph` (`Unsupported`, `BadDescriptor` for a stale stream or
     descriptor, `InvalidInput` for a stream being cancelled, `Busy` for a
     stream already claimed, found at the stream item before any sink);
     then `Busy` for a stream a graph node waits on; then `Busy` for too few
     slots, records or completion-queue entries. The graph comes back
     whole. Teardown retires every repeater first, so claimed events drain.
   - *Reporting.* One `RepeatTicket<'e>` (not `Clone`, one cancel). Each
     item reports `RepeatEvent::Item { seq, outcome }` as it ends, then one
     terminal `Ended { end, error }` (`next_repeat_event`,
     `wait_repeat_event`). An item's lane frees only when its event is
     taken, so the event queue is bounded by `max_in_flight`. An item's
     outcome is `Completed(item length)` when every sink completed, else
     the first failed node's outcome (a sink that sent short counts as
     failed and reports its own `Completed` count), else the first
     cancelled one's; when another sink of the item moved bytes, its
     effect is `Uncertain`, never understated. *Deviation from ruling
     `0146` D2*: `Ended` carries `RepeatEnd` (`Completed { items: u64 }`,
     `Failed`, `Canceled`) and the stream's error if the stream failed,
     not a `TerminalOutcome`, whose `u32` count cannot hold the items and
     whose error belongs to an item. Instances' completions are not
     reported by `reap`, and `wait` treats a repeater's operations as it
     treats a stream: `Wakeup::Idle` while only they run.
   - *Ordering.* Item k's sinks to a target start only after every sink of
     item k − 1 to that target ended. Completions report as they finish.
   - *Failure.* The repeater ends `Failed` and its in-flight items are
     cancelled. The stream stays armed: cancelling it is its
     `StreamTicket`'s authority. Continuing past a failure is a later
     opt-in flag.
   - *End of stream.* No new items are claimed; in-flight items drain,
     then the repeater ends `Completed`. The stream's end (or failure)
     reached the repeater's waiting instance, so its ticket holder sees no
     further event from it.
   - *Wiring.* Arming a lane takes one instance's share out of the
     reserve and plans the template again (a sink unregistered since
     fails the repeater); the plan must keep the template's nodes one for
     one, which admission checks (`Unsupported` otherwise), so the order
     gate names the right sinks. A sink the gate holds back is started
     in `Progress` but offered to no backend until its lane is released;
     cancelling it ends it without effect. Each freed slot and graph
     record goes back to the reserve while the repeater lives, so
     occupied plus reserved stays what admission held. If a sink fails
     before the next waiter starts, the engine must arm and cancel that
     waiter in the same pass. Teardown cancels every repeater through its
     lanes, then retires it.
   - *Stages, one commit each:* (1) *(done)* a pure model `src/graph/repeat.rs`
     (lanes, one waiter, the per-target order gate, phases) with Kani
     proofs: in flight ≤ cap, at most one waiter, the order gate, nothing
     stranded; (2) *(done)* the template builder and admission, with slot
     reservation in `Slots` and the proven admission arithmetic
     (`repeat::need`); (3) *(done)* engine wiring (`submit_repeat`, `RepeatTicket`,
     `RepeatEvent`, the repeater's own instances exempt from its claim),
     tested on io_uring (native and emulated receives), epoll, and kqueue
     on macOS and FreeBSD. Stage 3 must not lower a gated sink
     into an `io_uring` link: the link would bypass the order gate.
7. `CpuBound` with `HardwareCaps` wired into `Engine::scope` (items 8
   and 9). Ruled (journal `COMPLETION-ENGINE:0154`; branch
   `feature/cpu-bound`):
   - *First consumer.* `Transfer` from a buffer to a buffer, the last
     `Unsupported` cell of decision 39. Up to `INLINE_COPY_MAX` bytes
     (a constant, 4 KiB to start: an estimate until measured, §15) it runs
     `Inline` during `submit`, a bounded copy; above it, on `CpuBound`.
     The two buffers are distinct owned `IoBuf`s, so the copy never
     overlaps; `len` above either buffer's length is `InvalidInput` at
     submit. A started copy runs to its end: a cancel request has no
     effect, as for `Inline`, because the work is bounded.
   - *`CpuBound` backend.* `Backend::CpuBound`, the bit just below
     `BlockingPool`'s, so it is offered first (bit order is priority,
     §7), an auxiliary lane (`Lane::Cpu`) behind the optional `rayon`
     feature, off by default (§12). The variant and its mask bit exist
     in every build, so no bit moves with the feature; only
     `BackendMask::IMPLEMENTED` adds it, and without the feature the
     engine's lane is an uninhabited stub. Every engine of the process shares rayon's global pool, so
     the threads are never oversubscribed by one pool per engine: cutting
     context switches is one of charon's main goals (user ruling,
     journal `COMPLETION-ENGINE:0155`, overriding `0154` item 3). The
     first `Engine::scope` with the feature builds it eagerly
     (`rayon::ThreadPoolBuilder::build_global`), not on a first copy;
     the `ProcessControlBlock` records that it did, so later engines do
     not try again. Its size is the process's, so there is no `Config`
     field: rayon's own (`RAYON_NUM_THREADS`, else the available
     parallelism), or whatever the caller built before the first engine,
     which charon adopts. *Checked* (stage 3, rayon-core 1.13.0
     `registry.rs`): `build_global`'s error has an I/O `source` only when
     threads failed to start; "already initialized" has none, and comes
     both from adoption and from an earlier failed attempt, which
     consumes rayon's `Once` and leaves no pool (the first `spawn` would
     then panic). So `cpu::start_pool` returns the I/O error, and on the
     sourceless one asks `rayon::current_num_threads` under
     `catch_unwind`: a panic there is `ErrorKind::Other`. A pool that
     cannot start is `Engine::scope`'s error, never a lazy panic later.
     The pool is rayon's state, not charon's: the one exception to §11's
     "no global state", ruled by the user. A copy above
     `INLINE_COPY_MAX` is one `rayon::spawn`; inside it the copy splits
     in halves (`cpu::halves`, Kani-proven to cover it exactly) with
     `rayon::join` until each piece is at most 64 KiB (an estimate,
     §15), and once every piece is done the task posts the result on a
     `crossbeam-channel` and only then wakes the engine (post, then
     notify, §11). A task is `'static` (nothing joins the global pool),
     so it owns its sender and the engine's `RemoteShared` (the `Arc`
     behind `Remote`, whose notifier duplicate outlives the scope); a
     panic in it is caught and reported as `Other` with an unknown
     effect, since rayon aborts on an uncaught one. Teardown drains every
     copy of that engine before the scope returns; when the drain fails
     and the buffers leak, `CpuPool`'s `Drop` still waits for each copy
     not yet received, so no task outlives the scope or memory borrowed
     for it (§8; leak if quiescence fails, never free). A cancel has no
     effect on a copy rayon took, as for `Inline`: it is bounded. With
     no primary the engine selects on the pool's channel, `CpuBound`'s
     and the wakeup channel; with neither pool nor primary, on
     `CpuBound`'s alone.
   - *Without `rayon`.* `CpuBound` is absent from the active set and
     the blocking pool runs the large copy: a memory copy always
     terminates, so §11 holds. `plan_caps().cpu_bound` stays `false`
     (graph compute fusion is later work).
   - *`HardwareCaps`.* The first `Engine::scope` of a process probes and
     the `ProcessControlBlock` keeps the result, so later engines open no
     probe socket or file; `Engine::hardware_caps()` reports it. No internal consumer yet: a
     copy needs no ISA choice; kTLS and crypto read it later.
   - *Unsafe.* The copy works on raw pointers from `KernelSource`
     buffers (a `KernelSource` never becomes a slice, §9), in a new
     boundary module `src/cpu.rs`, added to the §9 list with its reason.
     *Deviation* (stage 2, journal `COMPLETION-ENGINE:0157`; overridable):
     a `KernelSource` need not be mapped or readable, so a CPU copy from
     any of them would fault or race where the kernel reports `EFAULT`.
     The engine takes every source and cannot ask for `CpuAccessible` or
     `CpuWritable`, so the source says it at run time:
     `KernelSource::cpu_view` (`CpuView::Kernel`, `Read`, `ReadWrite`),
     part of the trait's safety contract, `Kernel` by default. `Heap` and
     `SlabSlice` answer `ReadWrite`, `VmSlice` by its access, a buffer set
     by its member. `cpu::MemCopy::new` checks it with both lengths when
     the copy is described, so `Inline` and the pool run a checked value.
     A copy is exactly `len` bytes; `len` above the source's `len` or the
     destination's capacity is `InvalidInput`, as ruled. Both buffers come
     back in `Done::TransferBuffers`, since `Done::Transfer` holds one. A
     copy the pool has not started is cancelled with no effect; a started
     one runs to its end. A chain refuses a copy (`Unsupported`, no
     kernel link takes it). A graph without the pool admits a copy above
     `INLINE_COPY_MAX`, and the node fails when it starts, as any node no
     backend takes does; `submit` refuses it at once.
   - *Stages, one commit each:* (1) *(done)* `HardwareCaps` in
     `Engine::scope` and `hardware_caps()`, the probe taken once per
     process and kept by the `ProcessControlBlock` (`caps::Probed`); (2) *(done)* buffer to buffer `Transfer`: `Inline`
     up to `INLINE_COPY_MAX`, the blocking pool above, with the coverage
     row and `docs/coverage.md`; (3) *(done)* `Backend::CpuBound` with the `rayon`
     feature, the global pool started from the `ProcessControlBlock`,
     its lane and post-then-notify, taking the large copies, AGENTS §11
     and §0 updated for the ruled exception, with the command list run once more with `--features rayon`
     (CI as well). Each stage tested on every Linux primary.
8. `RawFcntl`, `RawIoctl` and `RawUringCmd` (decision 44).
9. Full OS socket families, `SendMsg`/`RecvMsg`/`SendMsgZeroCopy` (typed
   `cmsg`), `SendHandles`/`RecvHandles` (decisions 47 and 48,
   `docs/sockets.md`) and Windows socket registration alongside kTLS and
   protocols (items 12 and 13), then items 14 and 15.

Decisions 35, 36 and 45 are built (see item 7).

## Open decisions

- **The tier of `ResolveDns` on IOCP.** It is recorded as native, with no
  flag, but rests on the unverified cancel residual in "Name lookups"
  (a late `GetAddrInfoExCancel` could end another lookup if Windows
  reuses the handle's value). The alternative is an opt-in. Deferred by
  the user until charon runs on Windows, where the residual can be
  probed; until then the cell stays native.
- **Tier placement of Bluetooth and VM sockets (`docs/sockets.md`).**
  Whether Bluetooth (`AF_BLUETOOTH` on Unix vs `AF_BTH` on Windows) and
  VM sockets (`AF_VSOCK` on Linux/macOS/FreeBSD vs `AF_HYPERV` on
  Windows) share Tier-1 intent/address wrappers or stay separated in
  Tier 2 (`cfg(unix)` vs `cfg(windows)`) because their wire address
  structures and protocol constants diverge.
- **Q8 identity keys for non-IP kqueue sockets.** Whether FreeBSD's
  `fcntl(F_KINFO)` (`kf_sock_pcb`) and macOS's
  `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)` (`soi_so`) return unique,
  non-zero keys across non-IP families (`AF_ROUTE`, `AF_BLUETOOTH`,
  `AF_VSOCK`, `AF_SYSTEM`, `AF_NDRV`). Native macOS and FreeBSD tests
  cover IPv4 and Unix-domain sockets. The listed families remain unverified.
- **Non-IP Winsock extension support on IOCP.** Which IOCP socket
  extensions (`AcceptEx`, `ConnectEx`, `RIO`) support Windows' non-IP
  families (`AF_UNIX` stream, `AF_BTH`, `AF_HYPERV`) versus falling back
  to plain `WSASend`/`WSARecv` or `ConnectByName`/pool routes. Unverified
  until charon executes on Windows.
- **Move-and-close vs share-duplicate ergonomics on `SendHandles`.**
  Whether `SendHandles` (decision 48) offers both sharing (keeping the
  sender's descriptor) and consuming move (closing on `Completed`,
  handing back intact on a `NoEffect` cancel or failure, as `Close`
  does), and how `Uncertain` outcomes dispose of moved descriptors.
- **Windows `DuplicateHandle` T2 adoption API and macOS/Solaris
  `CLOEXEC`/truncation opt-ins.** The exact `unsafe` vouch shape for
  adopting a peer-supplied Windows handle value (versus
  `WSADuplicateSocketW` protocol-info blobs), and how `HandleBuf` bounds
  interact with macOS XNU's `msg_control` truncation behaviour
  (`docs/quirks.md`). Unverified until charon executes on Windows and
  macOS.

The questions previously open here are settled by Design decisions 6,
14–17, 21–23 and 43.

## Design decisions

1. **In-flight buffers live in the engine, not with the caller.** Handing
   `IoBuf<_, InFlight>` to the caller and relying on a panicking `Drop` is
   unsound: Rust cannot prevent `mem::forget`, and a panic in `Drop` does not
   stop the kernel from writing.
2. **`select` returns `Option<Backend>`**, and `candidates` yields every
   viable backend in order; an empty mask is never a backend.
3. **Counts are derived** from the enum, never written by hand.
4. **One op-indexed table** (`[BackendMask; COUNT]`) instead of per-backend
   capability masks. Per-opcode probing stays inside each driver, which can
   decline what it cannot run.
5. **No raw pointers in operations.** A path given as `*const u8` would
   reintroduce the use-after-free the buffer typestate removes. Path
   operations will own their path in the slot.
6. **Eager single-op submission with explicit batching over borrow-free
   targets.** Single `submit` remains eager so `TargetDescriptor::Borrowed`
   needs no lifetime beyond the call (`target_may_be_closed_once_submitted`).
   `queue` (staged until the next kernel entry) and `submit_chain` (linked)
   take `SyscallOp<'static, S>`, so a borrowed descriptor shorter than
   `'static` cannot be staged or linked (`compile_fail,E0597`). That leaves
   registered files and `'static` borrows. The type rung replaced the
   runtime option of duplicating the descriptor eagerly. There is no
   `submit_batch`: repeated `queue` calls followed by one `flush` are the
   batch.
7. **The cookie's slot field indexes the in-flight table**, typed `u24` so a
   cookie can only be built for a slot that fits.
8. **Opcode probing uses its own `u8` layout.** `rustix` types probe opcodes
   as a Rust enum, and a newer kernel reports values the enum lacks.
9. **Priority by bit order is only sound for the active set** ("implemented
   and probed"); otherwise RIO would be chosen for unregistered sockets, or
   Dispatch I/O ahead of the pool.
10. **The pool uses `std::thread::scope` with `crossbeam-channel`.**
    `crossbeam-channel` has no scoped threads of its own; the standard
    library's scoped threads let workers borrow engine state without `Arc`,
    at the price that the scope wraps the engine's whole lifetime.
11. **Backends are offered an operation before it changes state.** Parking
    the buffer first and undoing on decline needed a second enum to restore
    the operation and `unreachable!` arms where the two could disagree.
    Offering the still-unsubmitted operation removes both, and declining stays
    side-effect free by construction.
12. **Driver state is indexed by slot** (`slots::BySlot`), checked against
    the full cookie, instead of hashed by cookie or descriptor. Lookups need
    no hashing, storage is allocated once, and a stale entry cannot match a
    reused slot.
13. **The state machine is the API; async is a layer.** See
    [Layers](#layers-an-explicit-state-machine-with-async-on-top). Runtime
    integrations are optional, feature-gated adapters on top of the engine
    and its primary readiness/wakeup hooks, never replacing the core shard.
14. **Terminal outcomes carry explicit effect state.** Rather than inferring
    side effects from `ErrorKind::Canceled` vs byte counts, `TerminalOutcome`
    explicitly reports `Completed`, `Canceled(CancelEffect)` (`NoEffect`,
    `Partial`, `Committed`, `Uncertain`) and `Failed { error, effect }`
    (`FailureEffect`: `NoEffect`, `Partial`, `Uncertain`). Drivers report
    only facts (result, bytes moved); the engine classifies, so the rules
    sit in one place.
15. **`Inline` sits at the top of `Backend`; `CpuBound` sits above
    `BlockingPool`.** Proven non-blocking O(1) operations execute immediately
    on `Inline` without ring overhead; unbounded-runtime parallelizable work
    runs on `CpuBound` (Rayon) and falls back to `BlockingPool` when work
    cannot be parallelized (e.g. kernel-space `fd -> fd` copies).
16. **Windows pipes and sockets require explicit registration.** Associating
    a handle with an IOCP port is permanent for the handle's lifetime, so
    unregistered pipes and sockets are rejected rather than implicitly bound.
17. **DAGs are data, topologically ordered and engine-owned.** Encoding DAGs
    in the engine (with `src < dst` node indices) enables O(E) cycle checks,
    atomic slot reservation, kernel link/KTLS lowering and zero-intervention
    long-running pipelines without exposing mid-flight buffers to user code.
18. **Multishot operations are explicit streams, not overloaded single-shot
    tickets.** `StreamTicket` keeps the slot alive while `IORING_CQE_F_MORE`
    is set, pairs with `IORING_REGISTER_PBUF_RING` (or a re-arming userspace
    buffer-ring fallback), and composes with per-shard `SO_REUSEPORT` listeners
    via an intent-based `ReuseMode`.
19. **Every novel kernel service pairs a capability probe with a software
    fallback.** KTLS (per TX/RX direction), multishot, buffer rings, zero-copy
    sends, `splice`/`sendfile` and `madvise` prefault probe at startup or
    socket setup and fall back deterministically to `CpuBound`, `BlockingPool`
    or re-arming DAG stages where disabled or unsupported.
20. **Allocator metadata stays outside managed memory.** Virtual/device memory
    allocators keep all free-list, `GranuleOrder` extent and binding state in
    host metadata (`RegionId` plus offset/length) and gate CPU byte access
    behind `CpuAccessible` / `Mapped` typestates, so uncommitted,
    sparse-unbound or device-local memory cannot be dereferenced from the CPU
    and `VmDecommit`/`MADV_DONTNEED` align cleanly with large-folio backing
    granules.
21. **Graphs are built with a branded builder; shape is proven, resources are
    checked.** `OpGraph::build(|builder| ..)` hands the closure an
    `OpBuilder<'g, 'e, S>` with an invariant brand (`Shape::build`, the
    planner's model without operands, a `GraphBuilder<'g>`).
    `add(op, after: &[NodeId<'g>])` takes one `SyscallOp<'e, 'static, S>`
    and returns a `NodeId<'g>`, or the operation back in `Rejected`; a
    node can only name nodes added before it, so
    `src < dst` (and therefore acyclicity) holds by construction and a handle
    from another builder does not type-check (type-system rung, guide §3.4).
    `submit_graph` re-checks nothing about shape; it calls
    `Shape::plan_for_engine(self.plan_caps(), pipe_nodes, splice_peers)` to
    fuse zero-buffer `CopyFileRange` and pipe-eligible `Splice` handoffs,
    checks that a backend runs every planned node and that what each names
    is registered, describes the nodes without predecessors as `submit` does,
    counts the free slots (keeping `FusedPartner` + carrier slots 1-to-1
    with original tickets) and a free graph record (`Config::graphs`), or
    returns the whole graph intact in `RejectedGraph` (resource rung). A
    change of granules with a predecessor is checked when it starts, since
    its predecessors set the state it meets. The planned nodes live in
    the graph's slots as `FlightPhase::Pending`, offered to no backend, and
    allocate nothing. A node that waits holds the registered files it names,
    so `unregister` reports `Busy` until it starts. Which node starts, links,
    and ends when one ends is a pure function over bit masks
    (`graph/steps.rs`), proven to start each node at most once, only after
    its predecessors succeeded (or linked via `Progress::link_chain`), and to
    end every node exactly once. When `io_uring` links are supported,
    eligible linear chains (`IOSQE_IO_LINK`, chunked to `sq_entries`,
    preserving `Inline` priority and excluding `RecvSequential`, `Send`,
    `SendZeroCopy`, `SignalWait`, `LinkTimeout`, bounce transfers, and
    granule changes) submit together; otherwise, and on every other primary,
    the engine starts a node when the last predecessor's completion is reaped.
    A node that fails, is cancelled, falls short (a read, write, splice or
    tee that moved less than asked; a short receive or send does not), or is
    a timeout that expired ends its pending descendants, each reported
    `Canceled(NoEffect)` with its operation handed back unchanged (rulings
    0133, 0142), and cancels any running linked descendants in the backend
    on explicit user cancellation. A node whose start is refused (a granule
    check, a backend's `Rejected`) fails with `NoEffect` and ends its
    descendants the same way (ruling 0142). Cancelling a waiting node's
    ticket (or a `FusedPartner` ticket, which forwards to its carrier) ends
    it and its descendants at once; cancelling a running one ends its
    pending descendants at once, cancels linked descendants on io_uring, and
    ends itself when its backend reports. Teardown cancels all active
    nodes. Multishot streams occupy one slot of `Config::capacity`. Their
    provided-buffer rings are a separate budget (`Config::stream_buffers`,
    count times size), allocated in `Engine::scope`. Each active stream also
    reserves its ring's entry count
    as completion-queue headroom, taken from the in-flight cap. A completion
    queue that still overflows ends the stream with a terminal completion,
    and the caller re-arms.
22. **Protocol and crypto code comes from audited crates behind opt-in
    features; there are no crypto kernels in this crate.** `Quic` uses the
    sans-I/O `quinn-proto` state machine (feature `quic`). `Aead*` and `Hash`
    use the RustCrypto crates (`aes-gcm`, `chacha20poly1305`, `sha2`; feature
    `crypto`), which dispatch on CPU features internally. `HardwareCaps`
    chooses between *algorithms* (for example ChaCha20-Poly1305 when there is
    no AES instruction set), never between hand-written implementations. The
    TLS handshake stays with the caller (for example `rustls`). Charon takes
    the negotiated traffic secrets, then installs them with kTLS or keys its
    AEAD fallback with them. `RdmaVerbs` will bind `libibverbs` through a
    sys-level crate behind feature `rdma`; which crate is chosen when
    stage 13 starts, and the criteria are raw bindings, no runtime and an
    active release.
23. **Executor adapters live in this repository behind features and start
    with Unix.** Features `tokio` and `async-io` each add one adapter. The
    adapter registers the primary's pollable descriptor (the io_uring,
    epoll or kqueue descriptor) with the runtime's reactor (`AsyncFd`,
    `Async`) and calls `reap` without waiting when it is readable. Keeping
    them in the repository keeps adapter and engine versions in step, and
    the features keep the core free of runtime dependencies. Windows has no
    adapter yet: another runtime cannot wait on a completion port, and a
    forwarding thread would break the one-thread shard. Windows callers use
    `task::block_on` or call `turn` from their own loop until a design has
    been measured.
24. **Fixed transfers are a lowering, not separate operations.** A `Read`
    or `Write` whose buffer lies entirely inside a pinned slab goes out as
    `READ_FIXED`/`WRITE_FIXED`, with the buffer index taken from the slab
    whose range holds it (`unpinned_slabs_take_the_plain_path`). Explicit
    `ReadFixed`/`WriteFixed` variants would need `S: Fixed` on one variant
    of a `SyscallOp<S>` shared by all, so they could only reject other
    memory at run time; the lowering cannot be handed a foreign index and
    has no failure mode. `SyscallOpKind::ReadFixed`/`WriteFixed` remain
    names for this lowering and are not submittable: `supports` reports
    them `false`. Slabs are borrowed for the lifetime `'s` of the engine's
    `SlabSlice<'s>` buffers (`register_slab` is on
    `Engine<'_, SlabSlice<'s>>`), which the caller owns: a lifetime chosen
    by `Engine::scope` would demand `'static`. A slab therefore outlives
    every registration of it (`compile_fail,E0597` in `slab.rs`), and a
    leaked slice keeps its slab's mapping alive.
25. **Proofs are Kani harnesses over the shipped code; design models wait
    until they are needed.** Kani is the only tool compared
    (`docs/verification.md`) that checks the Rust that ships, `unsafe`
    included, gives counterexamples as unit tests, and adds no dependency.
    Its harnesses cover pure arithmetic and bookkeeping; system calls,
    kernel behaviour and threads stay with tests, Miri and loom. Deductive
    tools (Verus, Creusot, Prusti) and translations to Lean (Aeneas) were
    rejected: they cannot reach the unsafe modules or cost a manual proof
    per property. A model of the slot lifecycle, in Lean 4 or TLA+, is
    decided when multishot streams and DAG edges land. Lean 4 is also used
    for the input predicates of opt-in routes (decision 27) where Kani's
    bounds do not reach; each such proof is tied to the Rust by a Kani
    harness or test checking the same predicate.
26. **Operating-system quirks are the user's choice, with
    guarantee-keeping defaults.** Where a kernel forces a cost onto one of
    charon's promises (an unbounded wait, a leak, a copy, a fallback, a
    refusal), the engine does not pick the cost silently: each such quirk
    is catalogued in `docs/quirks.md` and, where more than one answer is
    sound, gets a flag in `Quirks` (`bitflags`, `Config::quirks`) plus a
    typed `Config` value if the choice needs one. The empty set keeps every
    documented guarantee; flags opt into the alternative, so new quirks
    leave existing configurations unchanged. The first is a zero-copy
    send's release at teardown (Q1): waiting is the default because it is
    what `Engine::scope` promises everywhere else, and
    `LEAK_UNRELEASED_ZERO_COPY` with `release_grace` trades it for a leak.
    Falling down the backend chain (a backend absent, refused by its probe
    or failing to start because of the environment) is routing, not a
    quirk, and happens silently, but only to a backend that keeps every
    guarantee the operation names: an operation naming a mechanism
    (`SendZeroCopy`) is `Unsupported` where the mechanism is missing, one
    naming a result runs on any backend that delivers it, and an invalid
    `Config` is rejected rather than routed around (`AGENTS.md` §8).
    `Engine::active_backends` and `Engine::supports` show where it landed.
    Limits (the ring size, partial-page advice) are reported as errors or
    capacities by default and listed there as well; decision 27 makes each
    one's alternative an opt-in. Ruled by the user: "document the
    behaviour and give the users the choice"; "the policy should always be
    to let the end user decide via bitbybit/bitflags config values how to
    handle quirks and provide sensible defaults".
27. **Opt-in tiers replace refusal as policy.** Charon aims to cover every
    asynchronous and system-call interface of its targets with no hole: a
    route that cannot keep the whole contract is offered behind an opt-in
    that names the promises (P1–P10, "Contract") it gives up, not refused.
    Four tiers, with gates that escalate so each is visible in review: T1
    breaks a promise other than memory safety (a `Quirks` flag, as in
    decision 26); T2 is unsafe by construction (an `unsafe fn`, and
    `IoBuf<S, Unchecked>` where the buffer leaves the engine's ownership;
    that state is reserved for T3 routes and any T2 route found to need
    it, ruled by the user: "that state is reserved for the T3 cases and
    possibly some T2 we encounter in the future");
    T3 is hazmat, resting on a claim nothing here can verify (`unsafe` plus
    `--cfg charon_hazmat`, `charon::hazmat`); T4 is provably unsound
    because of an OS defect and exists to report it (`unsafe` plus
    `--cfg charon_unsound`, `charon::unsound`, with the proof and a
    reproducer). The tier can depend on the input: a cell records the worst
    case, and a proven predicate at submit may run safe inputs at a lower
    tier. Without an opt-in every promise holds exactly. A refusal for a
    route behind an opt-in not taken is a new `ErrorKind`, `NeedsOptIn`,
    naming the tier and the way in; `Unsupported` remains for no route
    (not built yet, or the OS has no mechanism) and for the kernel's own
    answer. Coverage is a `const` table (`charon::coverage`) with a cell
    per operation and backend: the route without an opt-in (Native,
    Planned, Refused or Absent) and the worst opt-in tier, built or
    planned. Refused, its own state by the user's ruling, marks a route
    the backend has that only an opt-in opens; Absent, no mechanism at
    all. The drivers' `supports` read its native sets, and
    `docs/coverage.md` shows it as a matrix kept current by a test, with
    an inventory of each system's full asynchronous interface (every
    io_uring opcode, checked against `linux-raw-sys`; IoRing, Registered
    I/O, the calls taking an `OVERLAPPED`, the kqueue filters) and the
    kind that reaches each entry. Today's Limits keep their refusal as the default
    and gain an opt-in each (`docs/quirks.md`, "Opt-ins"). The rules are
    `AGENTS.md` §18; only T1 exists in code so far, and the other names are
    planned. Ruled by the user: "cover 100% of the various OS async/syscall
    API without hole, but with the caveat of letting the user opt-in to
    breakage and document why it breaks"; "Todays limits should also
    become opt-ins".
28. **Process-wide state is explicit: a `ProcessControlBlock`.** The
    library keeps no implicit global state (no `static`, `OnceLock` or
    `thread_local!` holding state). What belongs to the process rather
    than to one engine (the Windows console handler's blocked and pending
    signals, its armed waits and the ports it wakes, and whether Winsock
    is started) is in a
    `ProcessControlBlock` the user allocates (`const fn new()`, so a
    `static` or the stack) and passes by shared reference to every engine
    (`Engine::scope`). Every engine of a process must get the same block;
    engines on different blocks disagree about state the system has once.
    One system callback has no context argument, the console handler
    (`SetConsoleCtrlHandler`), and cannot be unregistered while the system
    may be running it, so blocking signals takes `&'static self` on every
    system: the first call installs the handler and records the block in
    one `static` pointer, and blocking through a different block is
    rejected. Engines themselves only borrow it. Atomics are
    `portable_atomic` (the user picks the backend), except those the
    kernel shares (the io_uring ring); interior mutability prefers atomics,
    then `crossbeam` structures, then hand-written lock-free code under
    `loom`, then a read-mostly lock; constant-bounded collections are
    `heapless`; `static mut` appears only in test bodies. Ruled by the
    user: "Avoid implicit/internal global state, make it explicitly passed
    to the engine instead" (`AGENTS.md` §11, guide §10).
29. **Bip buffers (`bbqueue`) only where a byte stream has one writer and
    one reader.** A bip buffer lends contiguous slices of a byte ring,
    released in order; `bbqueue` 0.7 does it lock-free (CAS on any target
    with pointer atomics, `portable-atomic` as a feature, `critical-section`
    and `maitake-sync` optional), enforcing one open slice per side at run
    time; a slice dropped uncommitted commits or releases nothing. None of
    today's queues fits: pool jobs have several readers and pool results
    several writers (and the engine waits on them with its wakeup channel
    in one `select!`); the ready and timer queues hold typed events on one
    thread; and kernel-visible buffers cannot be slices, since a slice is a
    borrow the kernel would outlive (§8, P1), `mem_forget` is denied, and
    completions arrive out of order while a bip buffer releases in order.
    *Candidates, when they are built:* (a) a per-stream receive buffer for
    the protocol layer (`Tcp`, TLS record and QUIC framing), where one
    receive is in flight per stream and the parser wants whole frames
    contiguous; it lives on the engine's thread, so a small single-thread
    bip buffer is weighed against the crate first (§12), and the receive
    still lands in an engine-owned buffer that is copied or handed over on
    completion, never a slice the kernel writes into; (b) byte pipes
    between `CpuBound` DAG stages on different threads, a true
    one-writer, one-reader stream, if the stages stream bytes rather than
    hand over whole buffers. Either adds `bbqueue` behind its feature,
    with `default-features = false` and `portable-atomic`, after a RustSec
    check. Asked by the user; verdict from a review of the crate's source.
30. **Reservations are owned like slabs; commits populate.** A
    `Reservation` is created before `Engine::scope` and borrowed by the
    engine for its whole life, so its committed granules can be the
    engine's buffers (`VmSlice<'r>`); memory an operation produced
    inside the scope could not be, since the buffer type is fixed when
    the scope is entered. Reserving and releasing are therefore one
    quick call each and not operations; committing and decommitting are,
    on the pool, since they take the address-space lock (not `Inline`)
    and no ring has an opcode for changing protection. Each granule's
    state lives in host memory, so a decommit is refused (`Busy`) while
    a slice holds a granule or another change is in flight, and nothing
    reaches memory without pages. A commit maps its pages before it
    completes, failing with `OutOfMemory` as Windows' `MEM_COMMIT` does;
    access alone is the T1 opt-in Q6. Ruled by the user: "Slab-shaped
    owner" and "Populate by default".
31. **Memory the kernel may use is a contract of its own (`KernelSource`);
    mappings are tiered by what reaches their bytes.** `IoBuf` and the
    engine need only `KernelSource`: an address this value holds, no
    Rust reference into it, usable from any thread. No backend forms a
    slice over an in-flight buffer; the Unix transfers go through
    `libc` with a raw address, and the kernel answers `EFAULT` for a
    byte it cannot reach, also for a file mapping truncated under it
    (`truncated_mappings_fail_transfers`, every Linux primary), reported
    as `BadAddress` and always `Uncertain`.
    `MemorySource` (mapped, initialised, exclusive) and `CpuAccessible`
    (byte accessors) build on it. For `MemMap`/`MemUnmap`: an anonymous
    mapping inside the engine's own reservation is what `VmCommit`
    already does, so `MemMap` maps files only; a file mapping used only
    as a kernel buffer is Native (done: a `KernelOnly` reservation,
    decision 36); a CPU view of a memfd sealed against writes and shrinking
    (`F_SEAL_WRITE`, `F_SEAL_SHRINK`, checked at submit) is Native,
    read-only and shared (decision 35: the kernel refuses a shared
    writable mapping of a write-sealed memfd); a
    CPU view of any other file is T2, an `unsafe fn` whose caller keeps
    "nothing writes or truncates the file while the view lives" (built:
    `vm::Vouch`, below);
    `MAP_FIXED` over memory charon does not own is refused. Ruled by
    the user: "Lets make the T2/Native split, with the addition of
    KernelSource".
32. **Several buffer types in one engine are a closed list, not `dyn`.**
    `Cons<H, T>`/`Nil`, written with `buffer_set!`, derives each of
    `KernelSource`, `MemorySource` and `CpuAccessible` from its members;
    `Member<M, I>` (sealed, index `Here`/`There<I>` inferred) gives
    `IoBuf::widen` and `IoBuf::narrow`, the way back to the member's
    own type and accessors, only in the user-owned states. Not `dyn
    KernelSource`: a box per buffer (§8) and no typed way back.
    Hand-written rather than `frunk`, of which it would use two traits.
    Inherent methods, not `From`/`TryFrom`: the index would be
    unconstrained in the impl, which would also overlap `From<T> for T`.
    Rust has no type inequality on stable, so a set is ordered and keeps
    duplicates; a duplicate only makes narrowing ambiguous. Purpose: the
    way to hand external buffers (Vulkan) to the engine and back. Still
    to come: embedding one set into a larger one; handle-backed
    members (`MemoryRegion`/`BufferSlice`, no address) are
    `OpaqueSource` (decision 33); the
    handoff itself is an engine operation waiting on the exported fence
    (`sync_file`), not a type. Asked by the user: "evaluate if rust's
    type system is capable of forming unions sets of buffer types",
    then "continue with the Recommendation".
33. **Memory with no address is a contract of its own (`OpaqueSource`),
    below `KernelSource`.** It holds only `capacity` (moved down from
    `KernelSource`) and the promise that the value holds that much
    memory, fixed across moves and threads; `KernelSource: OpaqueSource`
    adds the address. `IoBuf` and `widen`/`narrow` need only
    `OpaqueSource`, so a buffer set carries device memory (Vulkan,
    unmapped `dma-buf`) beside host memory; the engine, `SyscallOp` and
    the drivers keep `KernelSource`, so a set with such a member cannot
    be submitted (`compile_fail` in `buf.rs`). The handle accessor is
    decision 34. Asked
    by the user: "add a contract "RemoteSource"", then renamed: "Let's
    go with your suggestion" (`OpaqueSource`: the bytes are opaque to
    this process; "remote" suggested another machine, and
    `engine::Remote` exists).
34. **Memory in an object a descriptor names is `HandleSource`, a
    sibling of `KernelSource`, not below it.** `HandleSource:
    OpaqueSource` adds `descriptor() -> BorrowedDescriptor<'_>` and
    `offset() -> u64`: for the value's whole life, across moves and
    threads, the descriptor is open, names the same object and may be
    passed to the kernel from any thread, and the `capacity` bytes at
    `offset` in it are the memory. Nothing is promised about the
    contents (another process may map the same `memfd`), and the
    contract does not bound `offset + capacity`; code that adds them
    uses `checked_add`. A fork, not a chain: memory may have an address,
    a descriptor, both or neither, so neither trait implies the other,
    and a buffer type with both implements both. Buffer sets derive it
    by delegation, so a set of a `Heap` and a `HandleSource` is neither
    branch (`compile_fail` in `buf.rs`). Device memory with no exported
    descriptor (`VkDeviceMemory`) stays `OpaqueSource`; a buffer the
    backend registered is an engine id (index and generation, like
    `ResourceId`), not a trait. Taken before its first operation, which
    supersedes decision 33's "with the first operation that takes a
    handle". `MemMap` takes its file as a `TargetDescriptor` (a
    registered id, or a borrowed descriptor the pool duplicates;
    ruled "Both") with an offset and a granule range, not a
    `HandleSource`: a constructor from one can come later. Asked by the user: "then add the handle source".
35. **Readable and writable are separate promises (`CpuWritable`), and
    a mapping's access is a type parameter of its owner.**
    `MemorySource` promises memory mapped readable, initialised and
    written by nothing else; `CpuAccessible` plain loads (`as_slice`);
    `CpuWritable: CpuAccessible` adds mapped writable, plain stores and
    read by nothing else (`as_mut_slice`, `capacity_mut`, `fill_from`).
    `Heap`, `SlabSlice` and `VmSlice` (of the default `ReadWrite`
    access; decision 36) hold all of them, so nothing they allow
    changes; buffer sets derive `CpuWritable` by delegation, so a
    read-only member takes the store accessors from the set
    (`compile_fail` in `buf.rs`). The reason is the view of a sealed
    `memfd` (decision 31): on Linux 7.3 a `MAP_SHARED` writable mapping
    of a write-sealed memfd fails `EPERM`, a read-only one succeeds and
    cannot be `mprotect`ed writable (`EACCES`). The view is that
    read-only shared mapping, not a private copy. The access itself
    (none, read, read-write) will be a typestate parameter on the
    mapping's owner and the slices it hands out, not on `IoBuf`: a
    parameter there could disagree with the memory, and a buffer set is
    one `S`. It landed with `MemMap` as `Reservation<A>` (decision 36). An operation the kernel
    writes into (`Read`, `Recv`) is rejected at submit for a read-only
    buffer (`InvalidInput`, the operation returned intact) instead of
    failing with `BadAddress`, which is `Uncertain` and can lose a
    datagram; `KernelSource::protection`, defaulted to `ReadWrite`
    like `page_size` and forwarded by buffer sets, carries it, and
    `describe`, which every submission path runs, refuses it (ruled by
    the user: "Rejection seems reasonable"). The view landed as the
    `ReadOnly` access (decision 36). Ruled by the user: "We
    take the read-only shared view approach, but we encode the
    readable/writable state as a new typestate parameter".
36. **A reservation's access is a typestate parameter; how a change
    ended decides its granules.** `Reservation<A: Access = ReadWrite>`
    and `VmSlice<'r, A>` carry a sealed `Access`: `ReadWrite`
    (anonymous memory only, or a file on the caller's word, decision
    45; slices are `MemorySource`, `CpuAccessible`
    and `CpuWritable` through the capability traits `Readable` and
    `Writable`), `KernelOnly` (granules may map a file, so slices are
    `KernelSource` only: another mapping may write the pages, a
    truncation take them away, and the kernel answers `EFAULT` where a
    load would raise `SIGBUS`) or `ReadOnly` (granules map only a
    memfd sealed against writing and shrinking, read-only, so slices
    are `MemorySource` and `CpuAccessible` through `Readable`, never
    `CpuWritable`; no anonymous memory). What may back an access is a
    sealed constant (`Backs`: `Anonymous`, `AnyFile`, `SealedFile`),
    asserted per marker: a `Readable` access never `AnyFile`, a
    `Writable` one only `Anonymous`. Which changes each admits is one
    pure function (`admits`), proven with Kani to leave a granule
    backed only as its access allows. For `ReadOnly`, `MemMap` checks
    at submit that the file is sealed with `F_SEAL_WRITE` and
    `F_SEAL_SHRINK` (`F_SEAL_FUTURE_WRITE` alone leaves earlier
    writable mappings) and reaches the whole range, seals first, then
    size; seals are never removed and a shrink-sealed file only grows,
    so the check stays true, and the pool maps `PROT_READ` and populates
    the mapping (`MADV_POPULATE_READ`, Linux 5.14) before moving it onto
    the granules, so a hole in the file gets its page then and a
    shortage fails the map with no effect, never a later read. An older
    kernel may refuse even a read-only shared mapping of a write-sealed
    memfd; the map then fails with no effect, and there is no
    workaround (verified to work on Linux 7.3 only). An engine of `VmSlice<ReadOnly>` only sends from its
    buffers: an engine over a buffer set registers no reservations.
    The
    engine's registration points at the reservation's untyped core, so
    its table stays one type; an engine registers reservations of the
    access its buffer type names, one per engine. Each granule is
    `Reserved`, `Changing`, `Backed(backing)`, `Taken(backing)` or
    `Poisoned`; a slice gives its granule back with the backing it
    had. When a change ends, its `TerminalOutcome` is reduced to done
    (completed, or a cancel that committed), undone (`NoEffect`) or
    unknown (`Partial`, `Uncertain`), and one pure function, proven
    with Kani, maps change and ending to the granules' next state; the
    effect the caller sees and the table cannot disagree. A commit or
    decommit that ended unknown leaves its granules reserved, as
    before. `Poisoned` is for a change that could not put the address
    space back (stage 2b): nothing starts on it, and a dropped
    reservation releases every maximal run without poison and keeps
    the rest (Windows releases only the whole reservation). Ruled by
    the user with decision 35's view.

    `MemMap` (Linux pool) maps a regular file or block device, shared
    and read-write, into reserved granules of a `KernelOnly`
    reservation; the pool declines any other descriptor (§11: mapping
    a socket or device may wait on its driver). It maps where the
    kernel chooses first, so every refusal of the file (`EACCES`,
    `ENODEV`) leaves the reservation untouched, then moves the mapping
    onto the granules with `mremap(MREMAP_FIXED)`. A socket's failing
    `->mmap` under `MAP_FIXED` leaves a hole on Linux 7.3 (journal
    0068), which this order avoids. If the move fails, the range is
    reserved again with `MAP_FIXED_NOREPLACE`, which replaces nothing
    (`reserving_again_replaces_nothing`); at the exact address the
    failure had no effect and the granules are reserved, otherwise
    the worker reports `Moved::Unknown`, the effect is `Uncertain` and
    the granules are poisoned. As built, a move that failed before
    touching the granules (`mremap` checks the map-count limit before
    it unmaps the destination) also poisons them: the reservation's
    own `PROT_NONE` mapping is still there, and nothing yet tells it
    from another owner's. Decision 37 replaces that with a refusal
    where the kernel names mappings (built). `MemUnmap` maps anonymous memory with
    no access over them (`MAP_FIXED`), falling back to the same
    re-reserve; it fails only when that fails too (`Uncertain`,
    poisoned). The fate travels in the event's `Moved`, so no new
    channel exists between worker and engine. Ruled by the user:
    file operand "Both", failed `MAP_FIXED` "Re-reserve, then trust"
    (refined to re-reserve without replacing, then poison; amended by
    decision 37 for a move refused at the map-count limit).
37. **A limit is a refusal, never damage.** An accepted operation that
    reaches a system limit (descriptors, `EMFILE`/`ENFILE`; mappings,
    `vm.max_map_count`; locked memory) ends `Failed { error, effect:
    NoEffect }` with `ErrorKind::LimitReached`, and leaves
    every state it touched as it was. It is a failure, not a
    `Rejected`: the limit is met when the call runs, on a worker or in
    the kernel, after `submit` returned. Limits charon counts itself
    stay rejections at submit (`Busy`: a full engine, a full file
    table). `LimitReached` is apart from `Busy` (charon's capacity)
    and from `OutOfMemory` (the system out of memory); the operation
    kind decides at the completion boundary, since one `errno` can
    mean either (`ENOMEM`). Where charon cannot make a limit's failure
    `NoEffect`, the default refuses the route (`Unsupported`, or
    `NeedsOptIn` once it exists), and a T1 flag may accept the damage,
    naming P10. A backend that fails to *start* because of a limit
    still lets the next one take the operation (§8, routing); this
    rule is about operations a backend has accepted. Limits charon
    refuses are listed in `docs/quirks.md`, "Limits", as before.

    `MemMap` at the map-count limit (built): `mremap` checks the
    count under the mmap write lock before it unmaps the destination
    (upstream `check_map_count_against_split_early`, headroom of four;
    Linux 6.6 `mremap_to`, `map_count + 2 >= max - 3`), so a refusal
    at the limit leaves the granules intact. `ENOMEM` also stands for
    an allocation failing after the destination is unmapped, so the
    `errno` alone cannot say which. The reservation's mapping is
    named with a tag unique to it (`PR_SET_VMA_ANON_NAME`, when
    created and when reserved again); on `ENOMEM` the worker reads
    `/proc/self/maps` for the range, on the failure path only. Tagged
    throughout: untouched, the granules stay `Reserved` and the
    outcome is `LimitReached` with `NoEffect`. Otherwise the hole path
    of decision 36 runs. Naming needs `CONFIG_ANON_VMA_NAME`, probed
    once in `Engine::scope`; without it `MemMap` is `Unsupported`
    unless the caller sets a T1 flag that keeps today's poisoning.
    The pinning test fills the map table in a process of its own
    (`harness = false`); on a host whose `vm.max_map_count` is out of
    reach (Fedora sets 2147483642) it skips and the path is reported
    untested there. Ruled by the user: keep "Re-reserve, then trust",
    "with the amendment to refuse the operation if the process reaches
    the vm.max_map_count limit", and as policy, "if something would
    break because of a limit being reached, the operation is just
    refused with a new type of Refusal/Error"; refusal as a failure
    with `NoEffect`, and the default refusing where that cannot be
    verified, agreed (journal 0073).

    As built: the name is `charon:` and the reservation's base address
    in hexadecimal, set by `reserve` and again wherever a mapping is
    remade over granules (`MemUnmap`, reserving again); names survive
    the splits commits make. Where naming fails after an unmap, the
    granules keep working, but a later map of them refused at the limit
    is poisoned as before (a residual, `docs/quirks.md`). The worker
    unmaps its temporary mapping first, then reads `/proc/self/maps`
    through a buffer on the stack, allocating nothing at the limit; the
    reading (`sys::maps::Cover`) says intact only for a range wholly
    covered by `---p` mappings with the reservation's name, and anything
    it cannot read says no (Kani: `intact_means_every_address_is_ours`).
    `ENOMEM` from the first `mmap`, before anything moved, is also
    `LimitReached`: a shared file mapping charges no memory, so it is
    the limit of mappings or of address space (`RLIMIT_AS`, pinned on
    each primary by `tests/limits.rs`); `ENOMEM` from populating stays
    `OutOfMemory`. The probe (`sys::os::names`, once per pool) names a
    page and reads it back, so a missing `/proc` refuses too. Q7
    (`Quirks::MAP_MAY_LOSE_GRANULES`) is the T1 flag. The kernel where
    this was built (7.3.4, `CONFIG_ANON_VMA_NAME` unset) cannot name, so
    the named path is written and unit-tested in parts but has run on
    no kernel; ruled: "Build as ruled" (journal 0089).

    Descriptors (built): `EMFILE` and `ENFILE` are `LimitReached`
    wherever they come from (`ERROR_TOO_MANY_OPEN_FILES` and
    `WSAEMFILE` on Windows). Linux takes the new descriptor's number
    and file before it opens, accepts or creates anything
    (`get_unused_fd_flags`, `alloc_empty_file`). FreeBSD installs the
    descriptor after creating or truncating a file. Those `OpenAt`
    dispositions require Q9 and report `Uncertain` on `EMFILE`
    (`docs/quirks.md`, "Descriptors"). Where a backend duplicates the
    target at `submit` (`Target::persist`, `Target::duplicate`), the
    limit is met before the operation is accepted, so it comes back as
    `Rejected` with `LimitReached`, intact: an amendment of the rule
    above, which made every limit a failure; returning the operation is
    the stronger form of `NoEffect`. Pinned by `tests/limits.rs` on each
    primary (`RLIMIT_NOFILE` at the lowest free number: an open beside a
    held directory is rejected. An open by absolute path can create a
    file with Q9 on FreeBSD). At a soft limit of 3 or less, `std`'s duplicate
    (`F_DUPFD_CLOEXEC` from 3) gets `EINVAL`, reported as
    `InvalidInput`.

    Commits and decommits (built): `mprotect` changes a range's
    mappings one at a time and can stop at one after changing others
    (a split refused at the limit of mappings; for a commit, the data
    limit, `RLIMIT_DATA`, checked per mapping). On failure the worker
    sets the whole range back (no access for a commit, read and write
    for a decommit, before any page is freed); `mprotect` skips
    mappings already so. If that succeeds the granules are as they
    were, the failure `NoEffect`, and `ENOMEM` is `LimitReached`
    (the `errno` cannot tell a limit from the kernel's memory, and
    charon calls it a limit); if it fails, the effect is `Uncertain` as
    before and the granules are reserved. A populating commit that
    fails frees what it mapped the same way, keeping `OutOfMemory`.
    Windows reports a failed `VirtualAlloc` or `VirtualFree` as
    `Uncertain` (whether part was done is not documented). Pinned by
    `tests/limits.rs` on each primary: granule 0, committed, populated
    and decommitted, keeps a mapping of its own, so a commit of the
    whole reservation past the data limit gives it access and is then
    refused; afterwards every mapping of the range has no access
    (control: without the undo, granule 0 is left `rw-p`). A decommit
    at the limit of mappings is not reachable here and untested.

    Locked memory (built): io_uring charges the pages a zero-copy send
    reads, and the pages `register_slab` pins, to `RLIMIT_MEMLOCK`
    (unless the process has `CAP_IPC_LOCK`) before it sends or
    registers anything, and answers `ENOMEM` past it. For those two the
    engine reports `LimitReached`: a send `NoEffect` (nothing reaches
    the peer), a pin a plain error with nothing registered. The
    `errno` alone cannot tell the limit from the kernel's memory;
    the operation decides, as the rule says. The ring itself is
    charged on kernels before 5.12; that is a backend failing to
    start, so epoll takes over (routing). Pinned by `tests/limits.rs`
    on io_uring, with the limit at zero (controls: without either
    mapping the error is `OutOfMemory`).

    File size (built): a write, `CopyFileRange` or `Splice` into a
    file that starts below `RLIMIT_FSIZE` and crosses it can complete short
    at the limit (`Completed(n)`). FreeBSD ZFS can refuse the whole write
    with `EFBIG`. A transfer starting at or past the limit (or
    the file system's maximum), or a `Fallocate` reaching past it, fails
    with `EFBIG` (`ERROR_FILE_TOO_LARGE` on Windows), mapped to
    `LimitReached` with `NoEffect`, since Linux checks the limit before
    changing anything (sources in `docs/quirks.md`, "File size"). On
    Unix the kernel also raises `SIGXFSZ`, whose default action ends the
    process. Charon leaves the signal alone by default (observed on
    Linux 7.3: the pool and epoll get the kill, io_uring's own
    transfers do not); `ProcessControlBlock::ignore_file_size_signal`
    sets `SIG_IGN`, inherited across `fork` and `exec`, and documented as
    such. Ruled by the user (journal `COMPLETION-ENGINE:0096`): an
    explicit call, not something `Engine::scope` does. Pinned on each
    Linux primary in `tests/limits.rs`, with and without the call.
38. **Resources from elsewhere are handed to the engine, and named by
    branded, typed ids (built, but for offsets by type and the
    adapters).** `register` takes `impl
    Into<OwnedDescriptor>`: `std`'s files and sockets, `OwnedFd` and
    `OwnedHandle`, and through them socket2, mio and tokio
    (`into_std`). Registering transfers ownership; `unregister` hands
    the `OwnedDescriptor` back, to be turned into the caller's own
    type again, and the engine closes whatever is still registered
    when the scope ends. `AsRawFd` cannot transfer ownership and is
    not accepted; `AsFd` stays the borrowed path
    (`TargetDescriptor::Borrowed`). A crate-specific importer behind a
    feature is added only for a type with no route into `OwnedFd`.
    The id is `Registered<'e, K>`: branded with the engine scope's
    invariant lifetime, so it cannot cross engines or outlive the
    scope (replaces the unbranded `FileId`; the API is unreleased).
    An operation naming a registered id carries the brand too:
    `SyscallOp<'e, 'fd, S>` is invariant in `'e`, so an operation is
    built for one engine, and a helper that builds one is generic over
    `'e`. An operation naming no registered id could in principle be
    re-branded for another engine by a checked conversion; none exists
    yet. The kind `K` is fixed once at registration from `fstat` and
    `SO_TYPE`: `Seekable` (regular file, block device; positional
    offsets), `Sequential` (stream socket, pipe, FIFO, character
    device, and what `fstat` names no type for, such as eventfd and
    epoll descriptors; no offset), `Datagram` (also sequenced-packet sockets,
    which keep message boundaries), `Listener` and `Directory` (the
    only kind a path operation may start from: `DirectoryDescriptor`).
    That rules out `Statx` with an empty path (`AT_EMPTY_PATH`) on an
    open file of another kind, which the kernel allows: an `fstat` of a
    registered file is not built yet.
    `register` returns `Resource<'e>`, an enum of the typed ids;
    `register_as::<K>` checks for one kind and hands the descriptor
    back with `InvalidInput` on a mismatch. Apple systems lack
    the `SO_ACCEPTCONN` socket option. macOS reads the listener flag from
    `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)`. On Apple systems a stream
    socket is classified as `Sequential` when this query is unavailable.
    `registration_classifies_descriptors` exercises TCP and Unix-domain
    listeners against the native kernel.
    [XNU socket metadata](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/sys/proc_info.h).
    `register_as::<Listener>` also accepts a stream socket with no peer
    on Apple systems. Windows sockets
    have no route into `OwnedHandle` and close with `closesocket`,
    not `CloseHandle`, so they cannot be registered yet: that needs a
    descriptor type that owns a socket and closes it as one. Ruled by the user ("Both", "Fifth kind",
    journal `COMPLETION-ENGINE:0104`). Operations will take an offset
    only on `Seekable`, by type; ruled for a later branch, with
    `Transfer` (decision 39); borrowed targets keep `Option<u64>`. "Stream" stays the name of a
    multishot stream (`StreamTicket`). Registration is the one
    explicit act (P9: a Windows handle is never associated
    implicitly); after it the engine propagates the descriptor to
    every subsystem that needs it (io_uring fixed files, the
    completion port, epoll or kqueue interest). A descriptor from
    another runtime is usually non-blocking; registration sets the
    mode each backend needs and records the one it found, rather than
    inheriting one, and `unregister` (or the scope's end) restores it
    (ruled "Restore"). Measured on Linux 7.3: io_uring reads, receives,
    accepts and connects in either mode, and epoll transfers on pipes
    and sockets in either mode (`RWF_NOWAIT`); epoll and kqueue refuse
    `accept` and `connect` on a blocking socket (`ready_check`). So a
    readiness primary sets `O_NONBLOCK` on sockets only, and nothing
    else changes a mode; pipes and terminals are left alone (a terminal
    shared with the shell must not turn non-blocking). A duplicate the
    caller kept shares the mode meanwhile, and so do other
    registrations of the socket, in this engine or another: the
    `ProcessControlBlock` counts them, and the mode is restored only
    when the last lets go (ruled: "not restoring while another reg
    exists", journal `COMPLETION-ENGINE:0108`; `docs/quirks.md` Q8). An
    `Accept` or `Connect` in flight on a readiness primary counts too,
    from submit until it ends, so letting go of the registration
    meanwhile cannot make its socket block under it. A socket is
    identified by its `fstat` device and inode, except on FreeBSD, whose
    `fstat` reports 0 for both: there by its protocol control block's
    address (`fcntl(F_KINFO)`), and on macOS, which reports 0 for
    internet sockets, by the socket's handle, a salted hash of its
    address (`proc_pidfdinfo(PROC_PIDFDSOCKETINFO)`, Q8; ruled
    "choices green", journal `COMPLETION-ENGINE:0117`). On Windows a handle of a
    type the system does not know (`FILE_TYPE_UNKNOWN`: a device such as
    a TAP adapter) registers as `Sequential`, as on Unix. Adapters to borrowed-buffer traits (`AsyncRead`,
    `AsyncWrite`, `futures-io`) copy through an engine-owned buffer,
    since completion I/O must own its memory; they are feature-gated,
    documented as copying (a degraded route, §8), and charon's own
    async layer stays owned-buffer (`read(buf) -> (buf, result)`).
    Agreed by the user.
39. **Moving data is one operation that names a result, lowered by a
    table (built for direct requests and two-step bounce cells;
    `Buffer <-> Buffer` deferred to `Inline` / `CpuBound`).**
    `Transfer { from, to, len }` moves bytes between endpoints of three
    kinds, a buffer (`IoBuf`), a `Seekable` and a `Sequential`, lowered
    through routing rules indexed by `(source kind, destination kind)`
    and the active backends (§7):

    | From \ To | Buffer | `Seekable` | `Sequential` |
    |---|---|---|---|
    | Buffer | copy (`Inline` under a size bound, else `CpuBound`) | `Write` | `Send` / `Write` |
    | `Seekable` | `Read` | `CopyFileRange` | `Splice` (sendfile); `TransmitFile` on Windows |
    | `Sequential` | `Recv` / `Read` | `Splice` through a pipe | `Splice` through a pipe |

    Operations that name a mechanism (`Splice`, `Tee`,
    `CopyFileRange`, `SendZeroCopy`) stay, for a caller who needs that
    mechanism. Where a cell has no direct route, the lowering copies
    through a bounce buffer (`src/bounce.rs`): allowed by default, since
    `Transfer` names the result, not zero copies. Bounce buffers come
    from a budget sized in `Engine::scope` (`Config::handoff_buffers` ×
    `Config::handoff_buffer_size`); with none free the transfer is
    rejected (`Busy`), and Step 1 is capped at `handoff_buffer_size`. A
    two-step lowering reports what reached the destination: if the
    source is `Sequential` and fewer bytes were written than read, the
    rest have left the source, so the outcome uses
    `CancelEffect::PartialLoss` / `FailureEffect::PartialLoss`
    (`TerminalOutcome::lost()`), never `NoEffect`. Agreed by the user.
40. **Graph edges carry data through typed ports (buffer handoff built;
    `CpuBound` transforms and descriptor handoff planned).**
    Decision 21's builder orders nodes; data flow adds ports (`BufferPort`,
    `SeekablePort`, `SequentialPort`). `OpBuilder` (`read_seekable`,
    `recv_sequential`, `write_seekable`, `send_sequential`) leases a
    preallocated buffer from `Config::handoff_buffers` for the producer,
    passes the actual transferred byte count to downstream consumers, and
    returns the buffer once the producer and every downstream consumer
    have ended (`Progress::ended`). Mismatched ports do not type-check
    (the builder's brand already carries node ids). Transforms (`Aead*`,
    `Hash`, compression) are buffer-to-buffer nodes whose input port
    needs `CpuAccessible` and whose output port needs `CpuWritable`
    (item 9). Agreed by the user.
41. **Rewriting runs in a planning step, by proven rules (copy/splice fusion
    and io_uring `IOSQE_IO_LINK` lowering built; `CpuBound`/kTLS/GSO
    planned).** `Shape::plan(&capabilities)` (and engine-internal
    `Shape::plan_for_engine(caps, pipe_nodes, splice_peers)` wired at
    `Engine::submit_graph` using `Engine::plan_caps()`) rewrites a graph's
    shape once, before submission; a graph value is planned once (ruling
    0133), and `submit_graph` stays bounded and allocation-free. The rules
    are a `const` table (`REWRITE_RULES`, 6 rules), applied in one pass in
    topological order, so planning terminates and its cost is linear in the
    graph. `Read` then `Send`/`Write` (with at least one pipe endpoint and
    no `Medium::Other`) fuses into `Splice`; `ReadSeekable` then
    `WriteSeekable` fuses into `CopyFileRange`; `IOSQE_IO_LINK` lowers
    eligible linear chains on `io_uring`; planned `AeadEncrypt` + kTLS
    `Send`, adjacent `CpuBound` fusion, and UDP GSO remain for items 7/9. A rule applies only if it (1) removes only graph-owned
    intermediates (a buffer the caller gets back in `Done` keeps its
    bytes), (2) maps the fused result back to one `TerminalOutcome`
    per original node, so completions and cancelling look the same,
    and (3) keeps stream order. Each rule is a pure function over
    graph data with a Kani proof of (1) to (3). Agreed by the user.
42. **Charon covers operations; descriptor options stay with the
    caller, except the ones its design rests on (planned).** The
    coverage rule (decision 27) asks that every asynchronous interface
    be reachable. Configuring a descriptor (`setsockopt`, `ioctl`,
    `fcntl`) is synchronous, hands the kernel no memory beyond the
    call, and needs nothing the engine owns, so on a descriptor the
    caller owns (before `register`, or one passed borrowed) it stays
    the caller's, through `std`, rustix or socket2. That is a
    boundary, not a hole: io_uring's asynchronous `setsockopt`
    (`IORING_OP_URING_CMD` with `SOCKET_URING_OP_SETSOCKOPT`) adds
    nothing over the synchronous call and is not planned. The
    exception is configuration charon's own design depends on, which
    charon owns as typed intents: today the listener a shard accepts
    on (`ListenerSetup`: `ReuseMode`, `Steering`; "Multishot ops"
    above), whose options must be set before `bind` and whose meaning
    differs per system. `SharedPort` names a result (port shared and
    connections spread), so it routes per system (`SO_REUSEPORT`,
    `SO_REUSEPORT_LB`, a shared `AcceptEx` listener) and is
    `Unsupported` where no route spreads connections (macOS);
    `Steering` names a mechanism and exists on Linux only. To build a
    listener inside the engine, `Bind` and `Listen` become operations
    (`IORING_OP_BIND`, `IORING_OP_LISTEN`), planned beside
    `AcceptMultishot`. System-wide settings
    (`net.ipv4.tcp_migrate_req`) are read and reported, never set
    (§11: no implicit global state). A further option joins
    `ListenerSetup` (or a sibling intent) only when an engine feature
    depends on it. Agreed by the user. Amended by decisions 43
    (charon's own sockets) and 44 (raw controls).
43. **Charon sets options on what it creates, in three tiers
    (`SocketSetup` built; the rest planned).** Amends decision 42: on a socket charon creates
    (`Socket` → setup → `Bind` → `Listen`), charon applies typed setup,
    not only the options an engine feature rests on; on a descriptor
    the caller owns, options stay the caller's, as before. The setup
    (`SocketSetup`, later the same shape for opening files, durability,
    memory and the engine's own `Config`) has three tiers, placed by
    where an option's result exists: (1) on both families, named as a
    result and routed per system, `Unsupported` at submit where no
    route exists (`SharedPort` on macOS); (2) in one family only,
    `cfg(unix)` or `cfg(windows)`; (3) on one system only,
    `cfg(target_os)`. Family and system tiers are `cfg`-gated types, so
    naming a Linux option on macOS fails to compile (AGENTS §1). Each
    tier is a struct: `bitflags` for on/off options and typed fields for
    values and exclusive choices, so no combination contradicts
    another. Options the engine sets itself for an operation it runs
    (non-blocking mode, `SO_UPDATE_ACCEPT_CONTEXT`, `SO_ZEROCOPY`,
    `TCP_ULP`, `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`) belong to no
    tier. Options that apply after connect or accept, or change later,
    reach a socket charon created (registered, decision 38) two ways,
    both in the same tiers: a setup carried by `Accept` and `Connect`
    (`AcceptSetup`, `ConnectSetup`), applied before the completion
    reports the socket, and a `SetOption` operation on a registered
    socket or file, a new `SyscallOpKind` with its own table row and
    coverage cells (on io_uring it may lower to
    `SOCKET_URING_OP_SETSOCKOPT`, which decision 42 left unplanned for
    the caller's own descriptors). Least-loaded steering on Linux is
    split: the caller loads the `SK_REUSEPORT` program and its maps and
    passes their descriptors; each engine checks the maps once, inserts
    its listener into its slot of the socket array after `Listen` (a
    `bpf(2)` call, charon's only one, through `libc::syscall` with a
    hand-written `bpf_attr` layout), and stores its active-connection
    count in an mmap-able array slot on every accept and close. Where
    the insert is refused (no `CAP_BPF` while
    `kernel.unprivileged_bpf_disabled` is set), the setup fails with
    `PermissionDenied` and `NoEffect`; charon loads no BPF.
    `docs/options.md` is the catalogue, with each option's systems and
    how its existence was checked; a field is written only when the
    operation it belongs to is built. Agreed by the user: the scope
    (charon's sockets, the caller's descriptors stay theirs), the three
    tiers with `cfg`-gated family and system tiers, a result in tier 1
    when it exists on both families, engine-set options in no tier,
    both `SetOption` and the `Accept`/`Connect` setup, the split of
    least-loaded steering with charon inserting the listener, and
    catalogue before code.
44. **Raw descriptor controls are opt-in operations; what they reach
    on several systems becomes typed (planned).** Amends decisions 42
    and 43: on a socket or file charon holds (registered, decision 38),
    the caller can no longer reach `ioctl`, `fcntl` or io_uring's
    driver commands, so each is offered as an operation behind an
    opt-in, classified by AGENTS §18:
    - **`RawIoctl` (T3).** The request number and argument mean what
      the driver says, including drivers outside the kernel tree. How
      much memory it reads or writes through the argument, and whether
      it keeps the pointer, is a claim no type, proof or test here can
      establish, so the route is `unsafe` behind `charon_hazmat`, in
      `charon::hazmat`, and reported as unverified.
    - **`RawUringCmd` (T3).** `IORING_OP_URING_CMD`, the same claim, and
      asynchronous: a command such as NVMe passthrough reads user
      pointers until it completes. A buffer attached to the operation
      stays engine-owned until the terminal completion (AGENTS §8), so
      the unverified claim narrows to "the driver touches only the
      memory the command names, and none after it completes". io_uring
      only; `Unsupported` elsewhere.
    - **`RawFcntl` (T2 or T3, by command).** Each system's command set
      is closed and documented, so charon keeps a per-system table of
      the commands it knows with the size each pointer argument reads or
      writes, checked at submit. A command in the table is T2: an
      `unsafe fn`, whose `# Safety` asks only that the argument memory
      is valid for the call (the call is synchronous; nothing outlives
      it). A command not in the table is T3, as `RawIoctl`. Whether the
      table check suffices is proven over the table (Kani), not over the
      kernel.
    Rules for every raw route: state the engine relies on (non-blocking
    mode, close-on-exec, the options decision 43 keeps out of every
    tier) is refused through the table where charon can read the
    command (`F_SETFL` clearing `O_NONBLOCK` or setting `O_APPEND`,
    which makes a positional write ignore its offset, `O_DIRECT`, which
    puts alignment rules on every later transfer, or `O_ASYNC`;
    `F_SETFD`; and the commands that have the kernel send a signal for
    the descriptor, `SIGIO` by default, which ends the process:
    `F_SETOWN`, `F_SETOWN_EX`, `F_SETSIG`, `F_NOTIFY`, `F_SETLEASE`;
    ruled 2026-11-19, journal `COMPLETION-ENGINE:0096`), and is part of
    the `# Safety` obligation where it cannot (`FIONBIO` through
    `RawIoctl`); a command that can block (`F_SETLKW`, an unknown one)
    never runs `Inline` and reaches the pool only behind the P8 flag
    (AGENTS §11), so the default chain refuses it. Where the feature a
    raw control reaches exists on several systems, it is a typed, safe
    operation or setup in decision 43's tiers instead, named by its
    result: bytes waiting to be read (`FIONREAD`,
    `SOCKET_URING_OP_SIOCINQ`; tier 1), bytes not yet sent (`SIOCOUTQ`,
    `FIONWRITE`, `SO_NWRITE`; tier 2, Unix), durable flush to the
    medium (the existing `Sync`: `fsync`, `F_FULLFSYNC`,
    `FlushFileBuffers`), extent cloning (`FICLONE`, `fclonefileat`,
    `FSCTL_DUPLICATE_EXTENTS_TO_FILE`; tier 1, `Unsupported` where the
    file system refuses, a copy in its place only behind the P10 flag),
    a block device's size (`BLKGETSIZE64`, `DIOCGMEDIASIZE`,
    `IOCTL_DISK_GET_LENGTH_INFO`; tier 1), preallocation (`fallocate`,
    `posix_fallocate`, `F_PREALLOCATE`; tier 1), a pipe's buffer size
    (`F_SETPIPE_SZ`; tier 3, Linux). `docs/options.md`, "Raw controls",
    is the catalogue; `docs/quirks.md` lists the three opt-ins. The
    kinds join `SyscallOpKind`, `src/coverage.rs` and `docs/coverage.md`
    when built; until then each raw route is `Unsupported`. Agreed by
    the user: the three routes and their tiers, the guarded engine
    state, and typed operations for what several systems share.
45. **A CPU view of any file is a map on the caller's word
    (`vm::Vouch`, T2).** Decision 31's T2 route, built. `Vouch` is a
    token with a private field, made only by `unsafe fn Vouch::new`,
    neither `Clone` nor `Copy`, and carried by one
    `SyscallOp::MemMap` (`vouch: Option<Vouch>`), so the word covers
    one map and comes back with a refused operation. It is
    per-operation, not an `Access`: the obligation is about one file,
    and `ReadWrite`'s and `ReadOnly`'s `Backs` stay the checked
    default. `admits` takes an `Assurance` (`Checked`, `Vouched`):
    into a `ReadWrite` reservation a map is admitted only on a word
    and the file is mapped shared, readable and writable; into a
    `ReadOnly` one a word replaces the seal check and the file is
    mapped read-only; a `KernelOnly` one ignores it. An unmap is now
    admitted on every access, and `refusal` turns it away from granules
    that map no file, so a `ReadWrite` reservation without vouched
    maps answers `InvalidInput` as before, except on a granule changing
    or held by a slice, where it now answers `Busy`, as on `KernelOnly`
    (pinned in `vouched_views_read_and_write_files`). No `Backing` variant was
    added: the Kani harness `granules_are_backed_only_as_their_access_allows`
    is inductive, proving that a file comes to lie in an anonymous
    reservation only by a map on a word or an unmap that left one
    there (negative control: `admits` ignoring the word). At submit a
    vouched view needs a regular file reaching the range (`reaches`:
    `fstat`; a block device reports no length and is refused), opened
    for writing for a writable view (`EACCES` otherwise, a failure
    with no effect). The view is populated for reading only
    (`MADV_POPULATE_READ`), like the sealed view: populating for
    writing allocates the file's holes and changes its modification
    time (measured on btrfs and tmpfs, Linux 7.3), which a failed map
    could not undo, so the failure could not be `NoEffect`. A store
    into a hole, or into any page on a copy-on-write file system, may
    then need space; on a full file system it raises `SIGBUS`, which
    ends the process and touches no memory, so it stays outside the
    word (stated in `Vouch::new`'s `# Safety`). Device memory behind a
    regular file (`VM_IO`, `VM_PFNMAP`) cannot be populated and fails
    the map. The obligation, from submit (the length is checked then)
    until
    the granules stop mapping the file (an unmap that completes, the
    reservation's drop; never for a leaked slice or poisoned granules),
    nothing shrinks the file below the range, nothing but the
    reservation's slices writes it (another vouched mapping of the
    same bytes included), and for a writable view nothing else reads
    it. The refusal without a word stays `InvalidInput`; `NeedsOptIn`
    is planned for every built opt-in at once, not this one alone.
    `IoBuf<S, Unchecked>` is not used: the view's buffers stay in the
    engine while in flight. Ruled by the user: "continue, that state is
    reserved for the T3 cases and possibly some T2 we encounter in the
    future".
46. **Engines hand a closed set of objects to each other through
    types, not a mailbox.** Charon is thread-per-core: an
    engine stays on its thread, `!Send + !Sync`, and an object moves
    to another engine only by an explicit hand-over, never by sharing
    one runtime between threads. Ruled by the user (journal
    `COMPLETION-ENGINE:0111`): a closed set of API objects, operations
    included. What can move is decided by what an object names, not by
    whether it is `Send`: a value branded with one engine's `'e` names
    that engine and cannot travel, since two engines' brands are
    unrelated lifetimes. Measured and probed on Linux 7.3 (journal
    `COMPLETION-ENGINE:0112`):
    - **Moves as it is:** `IoBuf<Heap, _>` outside the engine,
      `KernelPath`, `MetadataBuf`, `SignalBuf`, `AddrBuf`, an
      unregistered `OwnedDescriptor`, and a `Completion`'s buffer and
      outcome (its cookie means nothing to another engine). They are
      `Send` and name no engine; the user's own channel carries them.
    - **Moves by a checked detach and adopt:** an unsubmitted
      `SyscallOp`, and a registered descriptor. `Engine::detach` turns
      one into a parcel that names no engine and is `Send`;
      `Engine::adopt` on the receiving engine brands it again. A refused
      detach or adopt returns the object intact (`Rejected`), as
      `submit` does. An operation is detached only if its descriptors
      outlive any borrow (`'fd = 'static`) and it names no registered
      id, or the descriptors it names are detached with it in one
      parcel, which adopt registers before it re-brands the
      operation. A registered descriptor is detached only while no
      operation in flight names it, finished or not, until its
      completion is reaped (`Busy` otherwise), on every primary: each
      registration counts the operations naming it. Ruled by the user
      over the alternative of allowing it on io_uring, whose
      operations hold the kernel's own reference to a fixed file, so
      `unregister` does not wait for them; a detach does, so no
      operation of the sending engine runs on a descriptor another
      engine has. It leaves
      every subsystem of the sending engine (io_uring's file table,
      epoll or kqueue interest), and keeps the kind it was classified
      as: adopt does not classify it again. Its blocking mode does not
      flap on the way: the parcel holds one count in the
      `ProcessControlBlock`'s mode table (Q8) from detach until adopt
      has joined the receiving engine's count, and a parcel dropped
      unadopted releases its count (restoring the mode if it was the
      last) and closes the descriptor. A count the parcel holds carries
      over into the receiving registration whatever its primary, so a
      socket moved from epoll to io_uring stays non-blocking until that
      registration lets go; a socket the parcel left as found gets what
      the receiving primary needs, as at `register`. A parcel names the
      `ProcessControlBlock` it was detached under: `detach` takes the
      block again (`InvalidInput` unless it is the engine's), so the
      parcel borrows it beyond the engine's scope (`'static` for a
      `static` block), and adopt on an engine of another block refuses
      it with `InvalidInput`.
      *Built for descriptors* (`src/parcel.rs`, `Engine::detach`,
      `Engine::adopt`), tested on io_uring, epoll and the pool, every
      pair across threads. *Built for operations* that name nothing of
      their engine (`Engine::detach_op`, `Engine::adopt_op`,
      `parcel::Operation<S>`): a registered descriptor or a
      reservation's range is refused with `InvalidInput`, the operation
      handed back, and the buffer source must be `parcel::Portable`
      (sealed; `Heap` only), so a slab's buffer does not compile.
      Bundling an operation with its descriptors is deferred.
      Parcels are a sealed trait (`Parcel`) with a `compile_fail`
      doctest against an outside implementation, and each member has
      a `const` assertion that it is `Send`.
    - **Never moves:** the `Engine`, `Remote` aside (it already crosses
      threads to wake its engine); `Ticket<Running>`,
      `Ticket<Canceling>` and `StreamTicket`; buffers in flight; `task`
      futures. Each names an operation one engine's kernel state is
      running: cancel it or let it complete, then move the result.
    - **Stays bound to its engine:** `Slab`, `SlabSlice`,
      `Reservation` and `VmSlice`. Their metadata is a `RefCell` in the
      engine's scope and their memory may be registered with its
      kernel state (io_uring's fixed buffers). Ruled by the user: "The
      slab and reservation memory stay bound to the engine they are
      from" (journal `COMPLETION-ENGINE:0113`). Bytes leave them by a
      copy into a `Heap` buffer, which moves.
    - **Windows:** associating a handle with a completion port is
      permanent (decision 16), so a registered handle the port knows
      cannot be detached; detach answers `Unsupported` on IOCP for
      it. `FileReplaceCompletionInformation` (`NtSetInformationFile`)
      may lift that; it is unverified and needs probing on Windows.
    - **io_uring:** `IORING_OP_MSG_RING` with `IORING_MSG_SEND_FD`
      could install a fixed file straight into another ring. It is a
      candidate fast path for adopt between two io_uring engines, not
      probed; the parcel path above is the baseline.

    Charon provides the types, not a mailbox. Ruled by the user:
    "charon should only provide the types" (journal
    `COMPLETION-ENGINE:0113`). The user moves a parcel over a channel
    of their choice and wakes the receiving engine with its `Remote`
    (`Remote::wake`, seen by `wait_or_wake`), posting before waking
    (§11 of `AGENTS.md`, "post, then notify"). Charon adds no queue,
    so it adds no capacity of its own to bound.

    *Prerequisite:* every value that names one engine's state must be
    branded with that engine, or a hand-over cannot keep them apart.
    `Ticket` was not: it is now `Ticket<'e, P>`, invariant in `'e` like
    `ResourceId`, and a ticket from another engine does not compile
    (`compile_fail` doctest on `Ticket`). Measured before the fix:
    engine A's ticket passed to engine B's `cancel` ended B's unrelated
    operation in the same slot and generation (`Canceled(NoEffect)` on
    B's read, on io_uring and epoll; journal `COMPLETION-ENGINE:0112`).
    `VmId<'e>` and `VmRange<'e>` are branded the same way (a foreign
    one was not tried at run time; the brand closes it by type). The
    four changes of granules (`Done::VmCommit`, `VmDecommit`, `MemMap`,
    `MemUnmap`) no longer hand the range back: a branded range there
    would brand `Done`, `Completion` and `Wakeup` with `'e`, and keep
    a completion from leaving the scope whole. The caller keeps the
    range (it is `Copy`). Ruled by the user ("Unit variants", journal
    `COMPLETION-ENGINE:0115`).
47. **All OS socket families and socket types are covered in three tiers
    (`docs/sockets.md`, planned).** Ruled by the user ("cover all socket
    types in this library"): charon aims to cover every socket family
    (`AF_*`) across its target operating systems (Linux, macOS, Windows,
    FreeBSD, OpenBSD, NetBSD, DragonFlyBSD, Solaris, illumos; catalogued
    in `docs/sockets.md`) and all five socket types (`Stream`,
    `Datagram`, `SeqPacket`, `Raw`, `Rdm`) rather than stopping at IPv4
    and IPv6.
    - **Three-tier `cfg` gating (mirroring decision 43):** Tier 1 covers
      families on both Unix and Windows (`AF_INET`, `AF_INET6`,
      `AF_UNIX` — `SOCK_STREAM` only on Windows; `SOCK_DGRAM` and
      `SOCK_SEQPACKET` report `Unsupported` there); Tier 2 covers
      family-scoped modules (`cfg(unix)`: `AF_ROUTE`, `AF_CAN`,
      `AF_BLUETOOTH`, `AF_VSOCK`; `cfg(windows)`: `AF_BTH`, `AF_HYPERV`);
      Tier 3 covers single-system modules (`cfg(target_os = ..)` /
      `cfg(target_vendor = "apple")`: Linux `AF_PACKET`, `AF_XDP`,
      `AF_NETLINK`, `AF_IEEE802154`, `AF_TIPC`, `AF_ALG`, and Linux
      `AF_CAN` sub-protocols `CAN_BCM`/`CAN_ISOTP`/`CAN_J1939`; Apple
      `AF_SYSTEM` and `AF_NDRV`).
    - **Compile-time `(Family, Type, Protocol, Address)` pairing:**
      operations and typed setup (`SocketSetup`, `AcceptSetup`,
      `ConnectSetup`, `SetOption`) pair each family with its valid
      socket types, protocol constants and `SocketAddress` layouts so
      impossible combinations fail at compile time (`AGENTS.md` §1–§3).
    - **Message I/O and control data:** `SendMsg`, `RecvMsg` and
      `SendMsgZeroCopy` carry peer addresses and typed `cmsg` payloads
      (`SCM_RIGHTS`, `SO_TIMESTAMPING`, `SO_TXTIME`/`SCM_TXTIME`,
      `AF_ALG`), decoded through explicit integer layouts (`AGENTS.md`
      §10).
    - **Registration, execution and ring boundaries:** `ResourceKind`
      classifies `Stream` as `Sequential` (or `Listener` once
      listening) and `Datagram`/`SeqPacket`/`Raw`/`Rdm` as `Datagram`
      (or `Listener` for listening `SeqPacket`), with Windows
      `OwnedSocket` joining `OwnedDescriptor` (decision 38) and Q8
      blocking-mode tracking covering all families. `Bind`/`Listen` run
      `Inline` only on proven O(1) IP sockets; non-IP families decline
      `Inline` (P6) and sockets never run on `BlockingPool` without the
      P8 opt-in. `AF_XDP` UMEM and `PACKET_MMAP`/`TPACKET_V3` rings keep
      host-side ring metadata over `Slab`/`Reservation`/`KernelSource`.
    - **Non-emulation boundary (P10):** charon covers kernel socket
      APIs, not non-socket character devices or userspace protocol
      stacks; absent socket families (such as `AF_PACKET`/`AF_XDP` or
      `AF_CAN` on BSDs, macOS, Windows, Solaris or illumos) are
      compile-gated or `Unsupported`, never emulated over `/dev/bpf*`,
      FreeBSD `Netmap` or STREAMS `DLPI`.
48. **Cross-process handle, descriptor and buffer transfer has dedicated
    operation kinds (`SendHandles`, `RecvHandles`; planned,
    `docs/sockets.md`).** Ruled by the user ("transfer Handle types/fds
    and buffers to other processes, to the extend that each OS allows it,
    with a dedicated OperationKind for it"):
    - **Distinct from intra-process primitives:** `Transfer` (decision
      39) moves bytes inside one process; `parcel::Descriptor` and
      `parcel::Operation` (decision 46) move registered descriptors and
      operations between engines of one process; `SendMsg`/`RecvMsg`
      carry general scatter-gather payloads and `cmsg`. Dedicated
      `SyscallOpKind::SendHandles` and `SyscallOpKind::RecvHandles` give
      cross-process handle and buffer passing explicit routing,
      ownership, coverage and quirk tracking.
    - **Per-OS lowering:**
      - *Linux:* `AF_UNIX` (`SOCK_STREAM`, `SOCK_DGRAM`,
        `SOCK_SEQPACKET`) `SCM_RIGHTS` via native `io_uring`
        (`IORING_OP_SENDMSG` / `IORING_OP_RECVMSG` with atomic
        `MSG_CMSG_CLOEXEC`) and `epoll` readiness + non-blocking
        `sendmsg`/`recvmsg`; `pidfd_getfd(2)` (`PTRACE_MODE_ATTACH_REALCREDS`)
        as a Tier 3 Linux pull extension.
      - *FreeBSD, OpenBSD, NetBSD, DragonFlyBSD:* `AF_UNIX` `SCM_RIGHTS`
        over `kqueue` + non-blocking `sendmsg`/`recvmsg` with atomic
        `MSG_CMSG_CLOEXEC` (and `MSG_CMSG_CLOFORK` on OpenBSD).
      - *macOS, Solaris, illumos:* `AF_UNIX` `SCM_RIGHTS` over `kqueue`
        or planned Solaris/illumos readiness drivers; all three lack
        `MSG_CMSG_CLOEXEC`, so setting `FD_CLOEXEC` via `fcntl` after
        `recvmsg` has a concurrent `fork`+`exec` inheritance race (T1
        quirk). macOS also has XNU's `msg_control` truncation leak
        (T1 quirk) and Tier 3 native Mach port rights /
        `MACH_MSG_OOL_DESCRIPTOR`.
      - *Windows:* `AF_UNIX` has no `SCM_RIGHTS` and is never faked over
        control bytes. Winsock sockets lower via `WSADuplicateSocketW`
        (needs target PID) -> `WSAPROTOCOL_INFOW` bytes over an IPC
        channel (`AF_UNIX` stream or named pipe) -> `WSASocketW`
        (`FROM_PROTOCOL_INFO`, `WSA_FLAG_NO_HANDLE_INHERIT`, Native);
        general handles and `CreateFileMappingW` sections lower via
        `DuplicateHandle(..., bInheritHandle = FALSE)` (needs target
        process handle with `PROCESS_DUP_HANDLE`) + raw handle integer
        over IPC, whose receiver adoption is a T2 (`unsafe`) trust
        boundary because the peer supplies a raw handle value. Handles
        already bound to IOCP cannot be cleanly detached on the sender
        (decisions 16, 46).
    - **Slot ownership and reusable `HandleBuf`:** `msghdr`,
      `msg_control` and a reference to every sent descriptor stay in the
      sender's engine slot until terminal completion (fixed-file indices
      `IOSQE_FIXED_FILE` apply only to the transport socket, never
      inside `SCM_RIGHTS`). Received descriptors are adopted as
      `OwnedDescriptor`s in `finish` into a reusable preallocated
      `HandleBuf` (sized like `AddrBuf`, no per-operation heap
      allocation).
    - **Buffer transfer without breaking P1:** plain `Heap`, anonymous
      `SlabSlice` and `VmSlice<ReadWrite>` have no OS object handle and
      only copy bytes in the IPC payload; zero-copy cross-process
      buffer sharing takes a `HandleSource` (decision 34: `memfd`,
      `dma-buf`, `shm_open` / `SHM_ANON`, Windows file-mapping section)
      plus caller-framed `(offset, len)` payload metadata. On the
      receiver, viewing the buffer goes through `MemMap` into a
      `KernelOnly` reservation (Native), write+shrink-sealed `ReadOnly`
      (Native, decision 35), or `vm::Vouch` (T2 `unsafe`, decision 45),
      never exposing peer-writable memory as safe
      `CpuAccessible`/`CpuWritable`.
    - **Kernel limits and restrictions:** `SCM_MAX_FD` (253 on Linux)
      per message; `SOCK_STREAM` requiring ≥1 payload byte; Linux
      `io_uring` fd/GC restrictions and `IORING_OP_SENDMSG_ZC` excluding
      `SCM_RIGHTS`; receiver `EMFILE`/`ENFILE` (`LimitReached`).
49. **Direct I/O: `OpenSetup`, `DirectAlign`, and `ReadDirect` / `WriteDirect`
    (Track 4a).** `SyscallOp::OpenAt` carries `setup: OpenSetup`
    (`CacheMode::{Cached, Direct}`), applying `O_DIRECT` on Linux, FreeBSD,
    and DragonFly, `fcntl(F_NOCACHE, true)` on Apple (closing on failure),
    and `FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING` helper flags on
    Windows. At registration, `Engine` probes non-zero power-of-two
    `DirectAlign` (`STATX_DIOALIGN` / `BLKSSZGET` / `fstatvfs` on Linux;
    `fstatvfs` on BSD/Apple; `FileModeInformation` + `FileStorageInfo` +
    `FileAlignmentInformation` on Windows; Apple cache mode read
    from the open file description with `F_GETFL`), preserves `Option<DirectAlign>` across
    `detach` / `adopt` via `parcel::Contents`, and exposes
    `Engine::direct_align`. `ReadDirect` and `WriteDirect` validate direct
    mode, writable buffer protection, `offset <= i64::MAX`, `len <= u32::MAX`,
    and `DirectAlign::check_single` eagerly before driver submit (returning
    `Rejected` intact on violation; empty `len == 0` satisfies `len_align`
    while still enforcing pointer and offset alignment), lowering on
    `io_uring` to `ReadFixed`/`WriteFixed` for pinned `Slab` buffers or
    `Read`/`Write` otherwise, and running through `WinIocp` or
    `BlockingPool` (`Inline` and readiness pollers decline). Registered direct
    descriptors reject cached `Read`, `Write`, `Transfer`, and cached seekable
    graph ops with `InvalidInput`, keeping direct and cached paths disjoint.
50. **Vectored I/O, Multi-Slab `Includes`, and `OpGraph` Linear Merge (Track 4b).**
    `IoBuf<S, St>` sequences up to `MAX_IOV` (16) segments run through
    `SyscallOp::{Readv, Writev, ReadvDirect, WritevDirect}` with raw
    `libc::{preadv, pwritev, readv, writev, preadv2, pwritev2}` /
    `io_uring` per-slot `iovec` arrays / Windows `ReadFileScatter` and
    `WriteFileGather` (`MAX_SCATTER_PAGES = 128`), never creating Rust slices
    over `KernelSource`. When every segment of a cached or direct vectored I/O
    lies inside one pinned slab, `io_uring` lowers to `READV_FIXED` /
    `WRITEV_FIXED` (raw SQE opcode bytes `60`/`61` on Linux 6.15+).
    `Includes<M, I>` lets `Engine::register_slab` pin arbitrary `SlabSlice<'_>`
    buffer sets without requiring the slab type to be `S` directly.
    `Shape::plan_for_engine` merges contiguous same-descriptor single-shot
    `Read`/`Write`/`ReadDirect`/`WriteDirect` chains of up to `MAX_IOV` nodes
    into `NodeOp::{Readv, Writev, ReadvDirect, WritevDirect}` and resolves
    per-node `Done::{Read, Write, ReadDirect, WriteDirect}` outcomes and byte
    counts back one-to-one (`vectored_outcomes_conserve_bytes_and_bounds`).
51. **Multishot Streams, Provided Buffer Rings, and `AcceptSetup` (Track 4c).**
    `Engine::{submit_accept_stream, submit_recv_stream, cancel_stream, next_stream_event, wait_stream_event}`
    drive long-lived `StreamTicket<'e, P>` slots yielding lifetime-branded
    `StreamEvent<'b, 'e>` items without disturbing single-shot `Ticket` /
    `Completion` invariants (`wait()` returns `Idle` when only streams run, and
    `sort_incoming` separates regular and stream CQ events). On Linux
    `io_uring`, `AcceptMultishot` and `RecvMultishot` use native multishot SQEs
    and a kernel `KernelPbufRing` (`IORING_REGISTER_PBUF_RING`), automatically
    recycling `buf_id` on `StreamBuf` drop (`PbufBook`); elsewhere (`epoll`,
    `kqueue`, `IOCP` recv) and on `-EINVAL`, the engine falls back
    transparently to single-shot re-arming backed by `StreamBufPool`.
    On a message socket (`SO_TYPE` read at submission) a zero-byte receive
    is an empty item and the stream goes on, the native multishot started
    again since the kernel ends it there; elsewhere, `SOCK_SEQPACKET`
    included, zero bytes end the stream (`docs/quirks.md`, "Zero-byte
    receives on receive streams").
    `Config::stream_cq_reserve` enforces `stream_cq_headroom` across streams
    and single-shot operations, and `AcceptSetup` is applied to each accepted
    socket in both single-shot `SyscallOp::Accept` and `submit_accept_stream`
    (closing the descriptor with `NoEffect` on setup failure).
