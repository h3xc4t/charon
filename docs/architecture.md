# Charon architecture

The design, the invariants it keeps, what is built, and what is still open.
Choices that are easy to get wrong are explained under
[Design decisions](#design-decisions).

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

## Where Charon sits

An asynchronous interface can be classified on separate axes: layer,
execution representation, I/O progress contract, scheduler topology, resource
model and cancellation contract.

| Axis | Charon |
|---|---|
| Layer | Userspace API over the kernel ABI |
| Execution | Explicit events (`submit` / `reap`) in `engine`; stackless futures in `task` |
| I/O progress | Completion, on every backend |
| Scheduler | Strict shard: one engine per thread, neither `Send` nor `Sync`; blocking work on scoped pool threads |
| Resources | Buffer owned by the engine until the terminal completion; descriptors borrowed (duplicated where needed) or registered |
| Cancellation | Best effort. Acknowledged by the operation's own terminal completion, which carries either `Canceled` or the real result |

Invariants and how they are met:

- **Resources stay valid until the last native access has ceased.** In-flight
  buffers live in the engine's slot table; neither dropping a ticket, dropping
  a future nor dropping the engine frees one early. Pool workers are scoped
  threads, so the engine's scope cannot end while one still runs.
- **Dropping a future detaches observation; it does not destroy in-flight
  resources.** `task::Operation` requests cancellation on drop and leaves the
  buffer where it is.
- **Every accepted operation has guaranteed terminal-result capacity.** Under
  io_uring an operation produces at most two completion entries (its own, and
  one for a cancel request); in-flight operations are capped at half the
  completion queue, minus room for the wakeup poll. `submit` returns `Busy`
  beyond the engine's capacity, which is also the backpressure signal.
- **Immediate rejection is distinct from accepted work.** A rejected
  operation is returned intact (`Rejected`); an accepted one always produces
  exactly one `Completion`.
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

An engine has at most one *primary* driver, which owns the thread's wait,
plus the pool. Only the Linux driver tests run in the test suite; the kqueue
and IOCP drivers are type-checked and linted for their targets
(`cargo check-targets`) but have not been executed.

## Design

### Typestates (`src/state.rs`)

- Simple states are empty enums: `Unsubmitted`, `Completed`, `Running`,
  `Canceling`.
- States with a state of their own are zero-sized structs: `InFlight<P: Phase>`.
- Marker traits (`BufState`, `UserOwned`, `Phase`) are sealed by a `pub` trait
  in a private module, so no private item appears in a public bound and no
  lint has to be suppressed. `private_bounds` and `private_interfaces` are
  denied crate-wide, and `compile_fail` doctests show outside impls are
  rejected.

### Buffer lifecycle (`src/buf.rs`)

```text
Unsubmitted --submit--> InFlight<Running> --cancel--> InFlight<Canceling>
     ^                         |                              |
     |                         +------ terminal result -------+
     |                                        v
     +---------------- reset ------------ Completed
```

`IoBuf<S: MemorySource, St: BufState>` exposes its bytes only when
`St: UserOwned`. The in-flight states have no accessors and are only ever held
by the engine.

`MemorySource` is an `unsafe trait`: stable address across moves, fully
initialised, exclusively owned, and accessible from any thread while in
flight. `Heap` is the only implementation so far.

### Operations (`src/op.rs`)

- `SyscallOpKind`: flat `#[repr(u8)]` enum of all 33 operations the router
  knows. `COUNT` and `ALL` are derived by macro.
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

### Engine (`src/engine.rs`)

`Engine::scope(&Config, |engine| ...)` creates the notifier, opens the first
allowed primary driver that passes its probe, starts the pool's scoped
threads, runs the closure, and tears everything down: cancel all, wait for
every terminal result, disconnect and join the workers. Teardown also runs
when the closure panics.

`submit` parks the operation in a slot (moving its buffer to
`InFlight<Running>`), then offers it to each candidate backend in priority
order. `Declined` tries the next; `Rejected` or no taker returns the
operation intact.

`reap` polls the primary driver before reading the pool's channel. Consuming
the primary's wakeup resets the notifier first, so a worker that posts after
the channel read notifies again and its result cannot be missed while the
engine sleeps (`pool_results_always_wake_the_engine`).

### Drivers (`src/sys/`)

- **io_uring:** raw `rustix::io_uring`, one kernel entry per submission.
  Pool wakeups come through an eventfd watched by a single-shot
  `IORING_OP_POLL_ADD`, re-armed after each wakeup; it references no user
  memory, so tearing down the ring with it pending is harmless.
- **epoll:** one-shot registration per transfer on a duplicate descriptor
  (also for registered targets, so several transfers on one descriptor do not
  collide),
  then `preadv2`/`pwritev2` with `RWF_NOWAIT` (offset −1 for the current
  position). Files without `RWF_NOWAIT` support fall back to a plain read, or
  a write of at most `PIPE_BUF`. The duplicate is deregistered before it is
  closed. Timers are a deadline queue driving the `epoll_wait` timeout.
- **kqueue:** one-shot `EVFILT_READ`/`EVFILT_WRITE` on a per-transfer
  duplicate descriptor, transfer bounded by the event's reported amount;
  `EVFILT_TIMER` timers (rounded up to whole milliseconds, because rustix
  encodes a duration with a zero millisecond part as whole seconds);
  `EVFILT_USER` wakeups.
- **IOCP:** serves only handles registered with the engine, because
  associating a handle with a port is permanent. A handle opened for
  synchronous I/O (checked with `NtQueryInformationFile`) is registered
  without association. Each `OVERLAPPED` lives in its own allocation until
  its packet arrives; packets for `OVERLAPPED`s the driver did not issue are
  ignored. End of file and a broken pipe read as zero bytes, as on Unix.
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
| 24–47 | slot index in the in-flight table |
| 48–63 | slot generation (stale cookies miss) |

### Errors (`src/error.rs`)

`Error { kind: ErrorKind, os_code }`, mapped from `errno` on Unix and Win32
codes (NTSTATUS via `RtlNtStatusToDosError`) on Windows.

### Future frontend (`src/task.rs`)

`Driver` borrows an engine through `Rc<RefCell<_>>`; `Driver::submit` returns
an `Operation`, a future resolving to the `Completion` (buffer included).
Operations are in flight from `submit`, not from the first poll. `block_on` is
a minimal single-future executor for the owning thread.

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
2. **Executor integration.** `task` is self-contained. Whether to integrate
   with an existing executor, and whether a hybrid topology (I/O on home
   shards, compute tasks migrating) is wanted, is undecided.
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
7. **The cookie's slot field indexes the in-flight table**, since there are
   no slabs yet.
8. **Opcode probing uses its own `u8` layout.** `rustix` types probe opcodes
   as a Rust enum, and a newer kernel reports values the enum lacks.
9. **Priority by bit order is only sound for the active set** ("implemented
   and probed"); otherwise RIO would be chosen for unregistered sockets, or
   Dispatch I/O ahead of the pool.
10. **The pool uses `std::thread::scope` with `crossbeam-channel`.**
    `crossbeam-channel` has no scoped threads of its own; the standard
    library's scoped threads let workers borrow engine state without `Arc`,
    at the price that the scope wraps the engine's whole lifetime.
