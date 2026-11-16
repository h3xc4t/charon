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
| Operation | One request (`SyscallOp`): read, write, fsync, timeout |
| Engine | The state machine that owns every in-flight operation (`engine::Engine`) |
| Slot | An operation's entry in the engine's fixed-size in-flight table |
| Cookie | 64-bit identifier of an operation: kind, slot, generation (`CompletionCookie`) |
| Ticket | The caller's proof of an accepted operation (`Ticket<Running>`, `Ticket<Canceling>`) |
| Completion | The one terminal result of an accepted operation, buffer included |
| Backend | A kernel interface or the blocking pool, one bit in `BackendMask` |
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
 task::Driver / Operation        |   Future frontend: an adapter, holds no
 (Future, Waker, block_on)       |   buffers and adds no guarantees
      |                          |
      v                          v
 engine::Engine   submit -> Ticket    cancel -> Ticket<Canceling>
                  reap / wait -> Completion (exactly one per accepted operation)
      |
      v
 drivers (sys/, pool.rs)   start -> Accepted | Declined | Rejected
                           cancel, poll -> terminal events
      |
      v
 kernel interfaces and worker threads
```

**The state machine.** The engine is plain data plus methods. Every call does
a bounded amount of work and returns; nothing runs unless the caller calls
`submit`, `cancel`, `reap` or `wait`. Two state machines nest:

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

What the engine promises, whatever the backend:

- **Exactly one completion per accepted operation**, and none for a rejected
  one. Completions arrive in no particular order.
- **A rejected operation comes back intact** (`Rejected`): `Unsupported` if
  no active backend takes it, `Busy` if the engine is full, `BadDescriptor`
  for a stale registration, or the backend's own refusal.
- **Resources stay valid until the last native access has ceased.**
  In-flight buffers live in the engine's slot table; neither dropping a
  ticket, dropping a future nor dropping the engine frees one early. Pool
  workers are scoped threads, so the engine's scope cannot end while one
  still runs. If teardown cannot reach quiescence, buffers are leaked, never
  freed.
- **Every accepted operation has room for its terminal result.** Under
  io_uring an operation produces at most two completion entries (its own, and
  one for a cancel request); in-flight operations are capped at half the
  completion queue, minus room for the wakeup poll. `Busy` is also the
  backpressure signal.
- **The engine thread does not block on I/O.** Readiness drivers only attempt
  transfers that should not wait: `RWF_NOWAIT` on Linux, transfers bounded by
  the reported amount on kqueue. Storage goes to the pool. Caveat for kqueue:
  if another process drains a blocking descriptor between the event and the
  read, the read blocks; give such descriptors `O_NONBLOCK`.
- **A transfer the descriptor cannot perform fails at once.** Readiness
  drivers check the access mode before waiting, so writing to a read-only
  descriptor reports `EBADF` as io_uring does, instead of waiting forever.
- **No worker can block forever.** The pool accepts only storage descriptors
  (regular files and block devices; disk handles on Windows), so shutdown
  always completes.
- **Guarantees are not weakened silently.** A backend is used only if this
  build has a driver for it and its probe passed. A parameter a backend cannot
  honour (the current file position on a Windows overlapped handle) is
  rejected, not substituted.

### What cancelling means per backend

| Backend | Cancel request | Outcome |
|---|---|---|
| io_uring | `IORING_OP_ASYNC_CANCEL` | `Canceled`, or the real result if it finished first |
| epoll, kqueue | Deregister the readiness wait | `Canceled` at once if no transfer happened yet |
| IOCP | `CancelIoEx` | `Canceled` (`ERROR_OPERATION_ABORTED`), or the real result |
| Timers (all) | Remove the deadline | `Canceled` at once if it has not fired |
| Blocking pool | Withdraw the job | `Canceled` if no worker started it; otherwise the real result |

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

`Backend` has 20 variants, one bit each in `BackendMask`; bit position is
priority. Drivers exist for these:

| Backend | Driver | Serves | Notes |
|---|---|---|---|
| `LinuxIoUring` | `sys/uring.rs` | read, write, fsync, timeout, cancel | Opcodes probed with `IORING_REGISTER_PROBE` |
| `LinuxEpoll` | `sys/epoll.rs` | read/write on pollable descriptors, timeout, cancel | Used when io_uring is unavailable; declines regular files |
| `DarwinKqueue` / `BsdKqueue` | `sys/kqueue.rs` | read/write on pollable descriptors, timeout, cancel | macOS, FreeBSD, DragonFly; declines storage |
| `WinIocp` | `sys/iocp.rs` | read/write on registered overlapped handles, timeout, cancel | Declines unregistered handles |
| `BlockingPool` | `pool.rs` | read, write, fsync on storage | Every platform |

The other 14 bits (`LinuxLibaio`, `WinIoRing`, `WinRio`, `WinApc`,
`WinEventWait`, `DarwinDispatchIo`, `DarwinPosixAio`, `BsdKernelAio`,
`SolarisEventPorts`, `SolarisDevPoll`, `PosixAio`, `PosixPoll`,
`PosixSelect`, `PosixSigio`) are routing data only: their table rows are
complete, but no driver exists, so they never become active.

An engine has at most one primary driver, which owns the thread's wait,
plus the pool.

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

`IoBuf<S: MemorySource, St: BufState>` exposes its bytes only when
`St: UserOwned`. The in-flight states have no accessors and are only ever held
by the engine.

`MemorySource` is an `unsafe trait`: stable address across moves, fully
initialised, exclusively owned, and accessible from any thread while in
flight. `Heap` is the only implementation so far.

### Operations (`src/op.rs`)

- `SyscallOpKind`: flat `#[repr(u8)]` enum of all 33 operations the router
  knows. `COUNT`, `ALL`, `index` and `pick` (table lookup) come from one
  macro, the only place discriminants are cast.
- `SyscallOp<'fd, S>`: the operations that can be submitted today: `Read`,
  `Write`, `FsSync`, `Timeout`.
- `TargetDescriptor<'fd>`: `Borrowed(BorrowedDescriptor)` (a `BorrowedFd` on
  Unix, `BorrowedHandle` on Windows) or `Registered(FileId)`.
- `FileId`: index plus generation into the engine's registered-file table; a
  stale one is rejected with `BadDescriptor`.
- `Ticket<P: Phase>`: non-clonable token returned by `submit`. `cancel`
  consumes `Ticket<Running>` and returns `Ticket<Canceling>`.
- `Completion<S>`: cookie, `Result<u32, Error>`, and `Done<S>` carrying the
  buffer back as `Completed`.

### Routing (`src/backend.rs`)

`OP_BACKEND_TABLE: [BackendMask; SyscallOpKind::COUNT]` lists, per
operation, every backend structurally able to run it, built by a `const`
loop and checked at compile time to have no empty row. `candidates(kind,
active)` yields the viable backends best first; the engine offers the
operation to each until one accepts.

### Engine (`src/engine.rs`)

```text
submit(op)
  |
  |-- describe: resolve the target, take raw parts of the still-unsubmitted buffer
  |       stale FileId ---------------------------------> Rejected(BadDescriptor)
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

`Engine::scope(&Config, |engine| ...)` creates the notifier, opens the first
allowed primary driver that passes its probe, starts the pool's scoped
threads, runs the closure, and tears everything down: cancel all, wait for
every terminal result, disconnect and join the workers. Teardown also runs
when the closure panics.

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
array. Per operation, the remaining costs are an `Arc` clone for registered
targets, a descriptor duplicate (a syscall) for readiness and pool
transfers, and, under epoll and IOCP, a timer-heap entry whose space is
reserved up front but can grow while cancelled timers wait to surface.

### Drivers (`src/sys/`)

- **io_uring:** raw `rustix::io_uring`, one kernel entry per submission.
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
  leads straight to its state; transfers are bounded by the event's reported
  amount. `EVFILT_TIMER` timers use the slot as identifier (rounded up to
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
- **Blocking pool:** `crossbeam-channel` job and result channels, workers
  spawned with `std::thread::scope` that borrow a per-slot state array and
  the notifier. Cancelling withdraws a job no worker has started; a running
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

### Future frontend (`src/task.rs`)

See [Layers](#layers-an-explicit-state-machine-with-async-on-top). `Driver`
borrows an engine through `Rc<RefCell<_>>` and keeps one watch per slot;
`block_on` is a minimal single-future executor for the owning thread.

## Verification

| What | How | Where it runs |
|---|---|---|
| Engine and futures | Every test once per Linux primary: io_uring, epoll, pool-only | Linux |
| Races | Stress loops for pool wakeups and cancel-versus-start | Linux |
| Kernel claims soundness depends on | `target_may_be_closed_once_submitted` and similar | Linux |
| Type-level rules | `compile_fail` doctests with error codes | Linux |
| Table shape | `const` assertions; pinned unroutable sets per active set | Build |
| `unsafe` outside syscalls | `cargo +nightly miri test --lib` | Linux |
| kqueue, IOCP, Windows pool | Type-checked and linted (`cargo check-targets`) | Not executed |

## Not built yet

- **Registered memory:** hugepage (`MAP_HUGETLB`) or CMA (`/dev/dma_heap`)
  slabs, pinned once with `IORING_REGISTER_BUFFERS`, used via
  `READ_FIXED`/`WRITE_FIXED`; `RIORegisterBuffer` and
  `BuildIoRingRegisterBuffers` on Windows. macOS has no equivalent.
- **Kernel fixed-file table:** registered files are engine-owned descriptors;
  io_uring's `IORING_REGISTER_FILES` is not used yet.
- **Signals as completions:** block the handled signals on the main thread
  before any other thread starts, then read a `signalfd` through the ring
  (`EVFILT_SIGNAL` on BSD/macOS, console handler posting to the port on
  Windows). Never block `SIGSEGV`, `SIGBUS`, `SIGFPE`, `SIGILL`; build the mask
  from an empty set so glibc's internal real-time signals stay unblocked.
- **More operations:** path operations, DNS (pool), sockets, and the rest of
  `SyscallOpKind`.
- **More drivers:** RIO and IoRing on Windows, FreeBSD kernel AIO, `libaio`.
  Combining RIO, IoRing and IOCP needs one operation registry with separate
  registration identities.
- **Cross-thread wakeup of `block_on`.** While it waits in the kernel only
  this engine's completions wake it.
- **Asynchronous prefault:** `IORING_OP_MADVISE` with
  `MADV_POPULATE_READ`/`WRITE` (completion means prefaulted, not resident).

## Open decisions

1. **Batched submission.** See design decision 6.
2. **Executor integration.** `task` is self-contained. Whether to add hooks
   for existing executors (a pollable readiness handle for the primary, or a
   waker registration), and whether a hybrid topology (I/O on home shards,
   compute tasks migrating) is wanted, is undecided. The state-machine API is
   enough to build either outside the crate.
3. **Effect state on cancellation.** Terminal outcomes could say "no effect /
   partial / committed / uncertain". Today that has to be read from the
   result (`Canceled` versus a byte count).
4. **Character devices without poll support** (`/dev/null`, `/dev/zero`) are
   `Unsupported` under epoll and kqueue, because the pool refuses everything
   but storage, while io_uring serves them. A pool path for devices known to
   end in bounded time is possible but undecided.
5. **Windows pipes and sockets outside registration.** Unregistered ones are
   `Unsupported` (the pool refuses them). Whether to register them
   implicitly is undecided, since association with the port is permanent.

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
6. **Submission is eager** (one kernel entry per `submit`). A borrowed
   descriptor is only sound while the borrow is alive; io_uring takes its file
   reference when it consumes the entry, and the readiness drivers and the
   pool take a duplicate. Covered by `target_may_be_closed_once_submitted`.
   Batching needs borrow-free targets, i.e. registered files.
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
    [Layers](#layers-an-explicit-state-machine-with-async-on-top).
