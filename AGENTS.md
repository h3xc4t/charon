# AGENTS.md — Coding & Architecture Guide

`charon` is a completion-based (proactor) syscall router in Rust: operations
are described by a flat enum, submitted to an engine, and reported back as
completions, with buffer ownership tracked in the type system.

- **`docs/rust-guidelines.md`** is the general Rust guide this repository
  follows. Its rules apply here unless this file overrides them (§0); the
  sections below restate the ones that matter most for charon and add what is
  specific to it. Section references like "guide §3.2" point into that file.
- **`docs/architecture.md`** holds the design, invariants, open decisions and
  design decisions. Read it before changing behaviour, and update it in the
  same change.
- **`docs/verification.md`** holds the formal verification: why Kani, what
  is proven, and how to write and read a proof.
- **`docs/quirks.md`** holds the operating-system quirks and the opt-ins
  (§18): kernel behaviour that conflicts with a promise charon makes, the
  choices the user has, the defaults, and the tier of each opt-in.
- **`docs/options.md`** catalogues the typed setup charon applies to
  what it creates (sockets, files, memory), by tier and system, with how
  each option's existence was checked (decision 43).
- **`docs/sockets.md`** catalogues OS socket families (`AF_*`) and socket
  types (`SOCK_*`) across the targeted systems, their three-tier `cfg`
  gating, cross-process handle/fd and `HandleSource` buffer transfers
  (`SendHandles`, `RecvHandles`, decision 48), operation boundaries and
  non-emulation rules (decision 47).
- **`docs/coverage.md`** shows `src/coverage.rs` as a matrix: what each
  backend does with each operation, with and without an opt-in.

## Layout

| Path | Holds |
|---|---|
| `src/state.rs` | Typestate markers and the sealing pattern; `Access` (`KernelOnly`, `ReadWrite`, `ReadOnly`) with `Readable`, `Writable`: what user code may do with a reservation's memory, and what may back it (`Backs`) |
| `src/stream.rs` | Multishot streams: sealed `StreamPhase`/`ActiveStream` (`StreamRunning`, `StreamCanceling`), `StreamKind`, `StreamId`, `StreamTicket<'e, P>`, `StreamBuf<'b, 'e>`, `StreamItem<'b, 'e>`, `StreamEvent<'b, 'e>`, proven `PbufBook` ring bookkeeping, and `stream_cq_headroom` admission math |
| `src/buf.rs` | `IoBuf<S, St>`; `OpaqueSource` (memory held, maybe no address), `KernelSource` (the kernel may use its address; `protection`, which rejects kernel writes into read-only memory; `cpu_view`, `CpuView`: what the CPU may do with it, checked before a copy between buffers), `HandleSource` (a range of an object an open descriptor names; sibling of `KernelSource`), `MemorySource` (mapped, initialised, written by nothing else), `CpuAccessible` (`as_slice`), `CpuWritable` (`as_mut_slice`, `fill_from`); `Heap`; buffer sets (`Cons`, `Nil`, `Member`, `Includes`, `buffer_set!`) |
| `src/op.rs` | `SyscallOpKind`, `SyscallOp`, `Endpoint` (a `Transfer`'s ends: a buffer, a registered `Seekable` at an offset, a registered `Sequential`; decision 39), `TargetDescriptor`, `DirectoryDescriptor`, `Completion`, `Done` (including `Done::Handoff`, and `Done::TransferBuffers` for a copy between buffers), `TerminalOutcome` (`transferred`, `lost`), `CancelEffect`/`FailureEffect` (`PartialLoss`), `Ticket<'e, P>` (branded with its engine, decision 46) |
| `src/resource.rs` | Registered descriptors (decision 38): `Resource<'e>`, `Registered<'e, K>`, `ResourceId<'e>`, branded with the engine's invariant lifetime; sealed kinds `Seekable`, `Sequential`, `Datagram`, `Listener`, `Directory` |
| `src/parcel.rs` | Objects in transit between engines (decision 46): sealed `Parcel`; `Descriptor<'p, K>`, a registered descriptor `Engine::detach` took out, which holds its blocking-mode count until `Engine::adopt` or its drop; `Operation<S>`, an unsubmitted operation naming nothing of its engine (`Engine::detach_op`, `adopt_op`), its buffer source sealed `Portable` (`Heap`) |
| `src/quirks.rs` | `Quirks`: the user's choice for each operating-system quirk (`docs/quirks.md`) |
| `src/path.rs` | `KernelPath`, `MetadataBuf`, `SignalBuf` and `AddrBuf`: a path (or host name) the kernel reads, and metadata, a signal record or resolved addresses written, after `submit`, owned through raw pointers |
| `src/backend.rs` | `Backend`, `BackendMask`, `OP_BACKEND_TABLE`, `candidates`, `select`; `TRANSFER_ROUTES`, the kinds a `Transfer` lowers to |
| `src/caps.rs` | `HardwareCaps`: CPU ISA and kernel offload capabilities attempted, never inferred (`KTLS` by a `TCP_ULP` attempt); `Probed`, the result the `ProcessControlBlock` keeps: the first `Engine::scope` probes, every engine reports it (`Engine::hardware_caps`) |
| `src/coverage.rs` | `COVERAGE`: per kind and backend, the route without an opt-in and the worst opt-in tier (`docs/coverage.md`); `native`, which the drivers' `supports` read |
| `src/cpu.rs` | CPU work on memory the engine holds: `MemCopy`, the copy a buffer-to-buffer `Transfer` lowers to, checked when described (`cpu_view`, both lengths) and run `Inline` up to `INLINE_COPY_MAX` (4 KiB), above it on `CpuBound` or, without the `rayon` feature, the blocking pool; `CpuPool`, the `CpuBound` driver (`rayon` feature; an uninhabited stub without it): copies split in halves (`halves`, proven) on rayon's global pool, started once by `start_pool` from the `ProcessControlBlock`, post then notify through the engine's `RemoteShared`, a teardown barrier on copies not yet received |
| `src/cookie.rs` | 64-bit `CompletionCookie` bit field |
| `src/error.rs` | `Error`, `ErrorKind`, OS error mapping |
| `src/direct.rs` | `DirectAlign`: power-of-two `O_DIRECT` / unbuffered I/O alignment validator (memory, file offset, transfer length, optional `max_io_bytes`) |
| `src/options.rs` | Three-tier setup (`OpenSetup`/`CacheMode`, `SocketSetup`, `AcceptSetup`, `ConnectSetup`, `ReuseMode`) and Linux eBPF reuseport steering (decision 43); `OpenSetup` applied to `OpenAt`; `SocketSetup` applied by `Inline` to a `Socket`; `AcceptSetup` copied at submission and applied to `Accept` / `submit_accept_stream` accepted sockets before completion; `ConnectSetup` and eBPF map insert unwired |
| `src/bounce.rs` | Pure state machine for two-step `Transfer` bounce lowering (`BounceSource`, `BounceStage`, `BounceAction`, `step`, `write_refused`) with `PartialLoss` tracking for sequential sources (decision 39) |
| `src/graph.rs` | Branded operation DAGs (decisions 21, 40, 41): `Shape` (nodes and edges without operands, built by `GraphBuilder`, `NodeId`), sealed data ports (`PortKind`) and the proven one-pass topological rewriter (`plan`, `plan_for_engine`, 6 `REWRITE_RULES` including zero-buffer `CopyFileRange` and pipe-eligible `Splice` with `SpliceMask`), kTLS rewrite per descriptor (`KernelTls`), fused outcomes per role (`map_fused_outcome`); `GraphOp<'e, S>` and `OpGraph<'e, S>` (`OpBuilder::add`, intermediate handoff builders `read_seekable`, `recv_sequential`, `recv_sequential_after_stream`, `write_seekable`, `send_sequential`, `send_sequential_after_stream`, `into_ops`), run by `Engine::submit_graph`; `RepeatGraph<'e, S>` (`RepeatGraph::build`, a per-item template of the stream item and `RepeatBuilder::send_sequential` sinks, at most `MAX_REPEAT_IN_FLIGHT` items in flight), kept compact (`Shape` and sink descriptors; `instance` rebuilds the `OpGraph`), run by `Engine::submit_repeat`; `RepeatTicket<'e>` (branded, one cancel), `RepeatId`, `RepeatEvent` (`Item { seq, outcome }`, `Ended { end, error }`), `RepeatEnd` |
| `src/graph/steps.rs` | Which nodes start, link, and end when one ends (`Progress`: `begin`, `link_chain`, `finish`, `cancel`, `ended`, `Step::cancel_linked`) over bit masks of predecessors; proven: each node starts at most once and only after its predecessors succeeded (or as a verified kernel link), ends exactly once, descendants of a failed or cancelled node end (ruling 0133), and a released handoff buffer never sees a holder run again; the engine's graph records step through it |
| `src/graph/repeat.rs` | Which items of a repeated stream subgraph run, wait and end (`Repeat`, `Lanes`, `End`, `StreamEnd`): at most `cap` lanes, one waiting on the stream, a per-target order gate derived from the lanes, stop and drain phases; proven: lanes stay within the cap, a sink sends only after every older item's sinks to its target ended, opened lanes are released, a stop cancels every instance in flight, the terminal event is reported once, nothing is stranded; `need`, what admission holds (lanes × nodes slots, a graph record per lane; proven exact); the engine's repeaters step through it |
| `src/slab.rs` | `Slab`, `SlabSlice`, `GranuleOrder`, `RegionId`, `PageSize`, `Pinning` |
| `src/vm.rs` | `Reservation<A>` (address space reserved before the scope, its granules' states in host memory; `A: Access`), `VmSlice<'r, A>`, `VmId<'e>`, `VmRange<'e>` (branded with the engine; decision 46): what `VmCommit`, `VmDecommit`, `MemMap` and `MemUnmap` change; `Vouch`, the caller's word for a CPU view of any file (T2); the proven transition function (`settle`) and admission rule (`admits`) |
| `src/slots.rs` | Preallocated slot table (`Slots`, `Vacant`) with vacant slots held in reserve for admitted work (`reserve`, `release`, `available`; proven), and per-slot driver state (`BySlot`) |
| `src/num.rs` | The crate's only numeric `as` casts, each provably lossless |
| `src/process.rs` | `ProcessControlBlock`: the process-wide state every engine borrows (§11) |
| `src/engine.rs` | `Engine`, `Config` (including `handoff_buffers`, `handoff_buffer_size`, `repeaters`): slot table, routing, `plan_caps`, registered files, `HandoffPool`; `queue`/`flush`/`submit_chain`; two-step `Transfer` bounce execution (`admit_bounce`, `finish_bounce`); `submit_graph` (planning via `Shape::plan_for_engine`, `PlannedOp` / `FusedPartner` / `Resolved` 1-to-1 outcome mapping, automatic `IOSQE_IO_LINK` lowering on `io_uring` chunked at `max_chain_len` while preserving `Inline` priority, `GraphRecord` + `GraphBuf`; handoff buffer leasing/release and node progression, ruling 0142); repeaters (`submit_repeat`, `cancel_repeat`, `next_repeat_event`, `wait_repeat_event`; `RepeatRecord`: reserves slots and graph records, claims the stream from other waiters and the stream event API, runs each item as a fresh graph record through the order gate without kernel links, and gives each instance's slots and record back to the reserve as they free); `Remote`, `Wakeup`, `wait_or_wake` |
| `src/sys/mod.rs` | Driver contract (`Driver`, `Request`, `Start`, `Event`), `Primary`, `Notifier`; `RegisteredFile` and its `ModeChange` (the blocking mode set at registration, undone at `unregister`); `ZeroRead` (what a zero-byte receive means, by `SO_TYPE`, asked by `os::zero_read`); `scatter_extend`, Windows' scatter/gather page-list rule, shared by `fill_scatter_segments` and graph fusion (proven) |
| `src/sys/pbuf.rs` | `BufferSlab`, `LeasedBuf<'b>`, fallback `StreamBufPool`, and Linux `io_uring` `KernelPbufRing` (`IORING_REGISTER_PBUF_RING` / `cqe_buffer_id`) |
| `src/sys/uring.rs` | Linux io_uring driver (fixed files/buffers, `READV_FIXED`/`WRITEV_FIXED`, `OpenSetup` direct opens, `AcceptMultishot`, `RecvMultishot` + `KernelPbufRing`) |
| `src/sys/epoll.rs` | Linux epoll driver (fallback) |
| `src/sys/kqueue.rs` | kqueue driver (macOS, FreeBSD, DragonFly; `cfg(kqueue)`) |
| `src/sys/iocp.rs` | Windows completion-port driver; signal waits on console events; name lookups through `GetAddrInfoExW`, whose completion routine posts to the port |
| `src/sys/unix.rs`, `src/sys/windows.rs` | Direct syscalls for the pool and readiness drivers |
| `src/sys/signal.rs` | The signal mask and signal numbers through `libc` (Linux, kqueue), for `SignalWait`; `signal/linux.rs` the signalfd record, `signal/kqueue.rs` taking a pending signal (`sigtimedwait`) |
| `src/sys/lookup.rs` | The pure halves of `ResolveDns` on IOCP: hosts as UTF-16, Windows' socket addresses read at their offsets (tested on every target); `Winsock`, the `ProcessControlBlock`'s start-up flag (Windows) |
| `src/sys/modes.rs` | `Shared`: the sockets registration made non-blocking for a readiness primary and the registrations that need them so, keyed by `SocketKey`, behind a `Mutex` (`Lock`); the `ProcessControlBlock`'s, so the mode is restored only by the last (decision 38, Q8; proven), compiled on every target |
| `src/sys/maps.rs` | Whether `/proc/self/maps` shows a reservation's granules intact after a failed map (`Cover`, proven; decision 37), compiled on every target |
| `src/sys/resolve.rs` | `getaddrinfo` through `libc` for `ResolveDns` on the Unix pool (Q5), with the `EAI_*` mapping |
| `src/sys/console.rs` | Windows console control events as signals: the mapping, the opt-ins a set needs, the `Block` of the `ProcessControlBlock` (blocked and pending sets, armed waits, ports to wake; tested, proven and loom-modelled on every target), the console handler (Windows) |
| `src/sys/fcntl.rs` | Closed per-system command table, argument shapes and engine-state guards for `RawFcntl` (decision 44), compiled on every target; unwired until `RawFcntl` lands (ruling 0096) |
| `tests/limits.rs` | `LimitReached` on each Linux primary, in its own process (`harness = false`): `MemMap` at the address-space limit, and at `vm.max_map_count` where reachable; opens at the limit of descriptors, and a failed `SocketSetup` closing its socket there; `VmCommit` past the data limit; writes, preallocations, copies and splices at the file-size limit (`RLIMIT_FSIZE`), in forked children with and without `ignore_file_size_signal`; on io_uring, `SendZeroCopy` and `register_slab` at the locked-memory limit |
| `tests/sigpipe.rs` | Native socket sends with the default `SIGPIPE` disposition, in a standalone process (`harness = false`) |
| `tests/sigterm.rs` | `SignalWait` on a process-directed `SIGTERM`, in its own process (`harness = false`) |
| `src/inline.rs` | `Inline` backend: proven never-blocking work run during `submit`, plus `Inline::handles` predicate so graph link lowering preserves inline priority |
| `src/pool.rs` | Blocking pool: scoped threads, `crossbeam-channel` |
| `src/timers.rs` | Deadline queue for drivers without kernel timers |
| `src/task.rs` | Optional `Future` layer over the engine |
| `src/sync.rs` | The atomics and lock of loom-modelled code: `portable_atomic` and `std`'s `RwLock`, or `loom`'s under `--cfg loom` |
| `src/macros.rs` | `flat_enum!`: `COUNT`, `ALL`, `index`, `pick` and the only discriminant casts |
| `build.rs` | Emits `cfg(kqueue)` |
| `clippy.toml` | Nesting threshold, test allowances, banned types and methods, doc identifiers |
| `.cargo/config.toml` | Global rustflags (PIC, full RELRO, CFG), `check-targets` alias |
| `.github/workflows/` | `ci.yml` (the command list below, plus MSRV, `cargo deny`, a publish dry run), `release.yml` (a tag `vX.Y.Z` becomes a GitHub Release, no upload), `publish.yml` (manual upload to crates.io); `docs/releasing.md` |
| `deny.toml` | `cargo deny`: permitted licences, advisories, duplicate versions, sources, the crates §12 bans |
| `Cargo.toml` `[package]` | Published as `charon-io` (`charon` is taken on crates.io), library name `charon`; MIT OR Apache-2.0; `include` lists what the crate ships |

## Commands

Run all of these before calling a change done; every one must be clean.

```sh
cargo fmt --check
cargo clippy --all-targets          # zero warnings; also evaluates generic const asserts
cargo check-targets                 # clippy for Linux, Windows, macOS, FreeBSD; zero warnings
cargo test                          # unit, doc and compile_fail tests
cargo test --release                # optimiser- and overflow-check-dependent differences
cargo build --release
cargo doc --no-deps                 # zero warnings
cargo +nightly miri test --lib      # needs: rustup +nightly component add miri
cargo +nightly test --doc           # also checks compile_fail error codes (stable does not)
cargo kani --lib                    # proofs; needs: cargo install --locked kani-verifier && cargo kani setup
cargo --config "target.'cfg(all())'.rustflags=['--cfg=loom']" test --release --lib console::model   # loom models
cargo +1.100 check --all-targets     # the declared rust-version
cargo deny check                     # licences, advisories, bans; needs: cargo install --locked cargo-deny
cargo publish --dry-run              # what crates.io would receive
actionlint                           # after changing .github/workflows
```

With the `rayon` feature, run `clippy --all-targets`, `check-targets`,
`test --lib` (both profiles), `doc`, Miri and the MSRV check once more
with `--features rayon`; CI does. Miri with `rayon` runs under
`MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-permissive-provenance -Zmiri-ignore-leaks"`:
crossbeam-epoch 0.9.21, which rayon uses, breaks Stacked Borrows inside
its own list (`internal.rs:567`), not in charon's code; rayon's global
threads never exit, which `-Zmiri-ignore-leaks` allows.

CI (`.github/workflows/ci.yml`) runs every one of these on Linux except
`cargo kani`, whose proofs need more memory than a hosted runner has. It
runs on the development machine: a commit that
touches proven code names the Kani harnesses it ran (all, or which ones)
in its message. CI denies
warnings per command (`-- -D warnings`, `RUSTDOCFLAGS`), never through
`RUSTFLAGS`.

- `cargo check` alone is not enough: monomorphised const assertions are only
  evaluated by `build`, `clippy` and `test` (guide §4.2).
- Engine and task tests issue real syscalls and are compiled out under Miri.
  Everything else must pass Miri.
- Shared engine and task tests run on each applicable Linux primary
  (io_uring, epoll, pool-only) and macOS primary (kqueue, pool-only).
- Kani proofs (`#[cfg(kani)] mod proofs`) are compiled only by
  `cargo kani`; clippy and the other commands never see them. See
  `docs/verification.md`.
- `check-targets` needs the targets installed (see `.cargo/config.toml`).
  CI runs engine, task, kqueue and signal tests on Apple Silicon. Intel
  macOS, FreeBSD and IOCP receive cross-target checks.
- A `RUSTFLAGS` environment variable replaces the flags in
  `.cargo/config.toml`; do not set it for routine builds. The CPU is left at
  the target baseline; set `-Ctarget-cpu` in your own cargo config.

## 0. Where charon departs from the guide

The guide targets `no_std` libraries and firmware. Charon sits on the
operating-system boundary, so these rules are overridden, each for the stated
reason. Anything not listed here follows the guide.

| Guide rule | Charon | Why |
|---|---|---|
| Libraries are `#![no_std]` (§8.1) | `std` crate | Threads, `OwnedFd`/`OwnedHandle`, `std::thread::scope` and OS errors are the job. Still write `core::` paths where an item lives there (`std_instead_of_core`) |
| `Vec`, `VecDeque`, `Box` banned (§2.2) | Allowed, sized in `Engine::scope`, where the size is only known at run time | Host-side engine allocated once at start-up; per-operation allocation needs a reason (§8). A collection whose bound is a constant is `heapless` (guide §10). `HashMap` and `HashSet` stay banned: per-operation state is slot-indexed |
| `Arc` banned (§2.2) | `Arc<OwnedDescriptor>` for registered files; one `Arc` per engine behind `Remote`, which `CpuBound`'s tasks also hold; `task`'s waker | Registration is dynamic, so workers cannot borrow a descriptor from the scope; the strong count is also what makes `unregister` report `Busy`. `std::task::Wake` needs `Arc`, and a `Remote` inside a `'static` waker cannot borrow from the scope, nor can a rayon task, which nothing joins |
| No global state (guide §10) | Rayon's global pool, with the `rayon` feature (`CpuBound`); the `ProcessControlBlock` records that the first engine started it | One pool for every engine cuts context switches, a main goal (user ruling, journal `COMPLETION-ENGINE:0155`); the pool is rayon's state, not charon's |
| `Rc<RefCell<_>>` banned (§8.5) | Used by `task::Driver` | Futures on one thread share one engine; the borrow never crosses a waker call |
| `panic = "abort"` in release (§2.1) | Unwinding kept | `Engine::scope` promises teardown (drain, join) when the closure panics, and tests check it |
| Error enums via `thiserror` (§5.1) | `Error { kind: ErrorKind, os_code }` | One normalised kind plus the raw OS code across three platforms; no dependency needed. `ErrorKind` is `#[non_exhaustive]` |
| `excessive-nesting-threshold = 3` (§2.2) | 4 | The lint counts an `impl` block as a level, so a method with a `match` arm block is already at 4; the guide's 3 is for free functions |
| `allow-*-in-tests` keys cover test code (§2.2) | Plus one `#[expect(clippy::expect_used, clippy::excessive_nesting)]` per test module | The keys do not reach test helper functions, and engine test bodies run inside per-backend closures |
| `rustfmt.toml` from §2.3 | Stable settings only | `imports_granularity` and `group_imports` are nightly-only and stable rustfmt warns about them |

## 1. The enforcement ladder

Every invariant goes on the highest rung that can hold it:

```text
type system  >  const evaluation  >  lint  >  proof  >  unit test  >  debug_assert  >  runtime error
```

A **proof** is a Kani harness: the property is checked for every input
within stated bounds, against the code that ships, with a counterexample
when it fails (`docs/verification.md`). It sits below lints because it runs
outside the compiler, and above unit tests because it covers every input,
not a sample. Use it for arithmetic, encodings and bookkeeping that must
hold for all values (cookies, slot tables, slab offsets). It cannot reach
system calls, the kernel or threads; those stay with tests, Miri and loom.

- Moving a check **down** the ladder needs a stated reason: a comment, or
  `reason = ".."` on an `#[expect]`.
- `panic!` is not a rung. It marks a broken internal invariant only (§4).
- What cannot be checked statically is checked **once, at the boundary**
  (kernel probe results, completion entries, cookie decoding) and converted
  into a type that makes the check unnecessary afterwards.

## 2. Typestates: mandatory

Any value whose set of valid operations changes over its life is a typestate,
not a struct with a status field and runtime checks (guide §3.2). Use
typestate for protocols checked at compile time; use an enum plus a table for
state that changes at run time in response to events (the slot table's
`Flight`).

### Shapes

- **Simple state:** an empty enum. It has no values, so it can only be a type
  parameter.

  ```rust
  #[derive(Debug)]
  pub enum Unsubmitted {}
  ```

- **State that has a state of its own:** a zero-sized struct with a type
  parameter bounded by a marker trait.

  ```rust
  #[derive(Debug)]
  pub struct InFlight<P: Phase>(PhantomData<fn() -> P>);
  ```

- **Marker traits are sealed** by a `pub` trait in a private module. `pub`,
  not `pub(crate)`: a crate-private supertrait trips `private_bounds`, which
  is denied. The pattern needs no lint suppression; do not add one. Generic
  `impl`s are bounded on the **public** markers, which downstream code can
  name but not implement.

  ```rust
  mod sealed {
      pub trait Sealed {}
  }
  pub trait BufState: sealed::Sealed {}
  ```

- **The carrier holds the state as `PhantomData<fn() -> St>`**: covariant,
  and the marker never affects `Send`, `Sync` or drop checking. Pick the
  variance on purpose (guide §3.5): `fn(T) -> T` for invariant brands,
  `*const ()` to opt out of `Send`/`Sync` (the engine does).

### Rules

1. **Transitions consume `self` and return the new type.** No `&mut self`
   method changes what a value is allowed to do. A transition that can fail
   returns the original value in the `Err` (`engine::Rejected`); it never
   drops it.
2. **Methods exist only where they are valid.** Write
   `impl<S> IoBuf<S, Unsubmitted>` or bound a shared block by a capability
   trait (`impl<S, St: UserOwned> IoBuf<S, St>`). Never write a method on
   every state that checks the state at runtime.
3. **Group states by capability traits**, not by listing them. A new state
   opts into existing behaviour by implementing the trait.
4. **A typestate cannot stop `drop` or `mem::forget`.** A state in which
   dropping would be unsound (the kernel still holds a pointer) must never be
   reachable by user code: make its constructor crate-private and keep the
   value inside an owner that outlives the hazard. This is why in-flight
   buffers live in the engine and callers hold a `Ticket`. The one
   exception is a T2 opt-in (§18): an `unsafe fn` may hand such a value to
   the caller in its own state (`IoBuf<S, Unchecked>`, planned and
   reserved for T3 routes and any T2 route found to need it; no T2 route
   built so far does), and its
   `# Safety` section makes keeping it alive the caller's obligation.
5. **Tokens are not `Clone` or `Copy`** when holding one is what authorises an
   action (`Ticket<Running>` authorises exactly one cancel). Where
   `missing_copy_implementations` asks for `Copy` on such a type, answer
   with `#[expect(missing_copy_implementations, reason = "..")]`.
6. **Type-level state meets runtime storage in one place.** A table of mixed
   states is an enum of typed values (`FlightPhase::Running(Held<S, Running>)`,
   `FlightPhase::Canceling(Held<S, Canceling>)`), converted with the same
   consuming transitions. Do not replace it with an untyped flag.
7. **Every sealed trait and every forbidden transition has a `compile_fail`
   doctest**, annotated with the error it expects (` ```compile_fail,E0277 `).
   Stable rustdoc does not check that code; `cargo +nightly test --doc`
   does. Where the full diagnostic must stay checked, use `trybuild`.
8. **Tag types derive the full set** (`Debug, Clone, Copy, PartialEq, Eq,
   PartialOrd, Ord, Hash`), so derives on containers generic over them never
   gain unsatisfiable bounds (guide §18.3).
9. **Keep states honest.** Add a state when a real invariant differs; do not
   add one for documentation value.

Related type-level tools to reach for before a runtime check: newtypes for
every id and unit (`ResourceId`, `CompletionCookie`), `NonZero*` for values that
cannot be zero, zero-sized capability tokens, and branded indices
(guide §3.4–§3.6).

## 3. Compile time first

- **Exhaustive `match` with no wildcard** on crate enums, so adding a variant
  is a compile error at every place that must decide (`backend::capable`,
  `SyscallOp::kind`). A `_` arm is allowed only for foreign or
  `#[non_exhaustive]` types, or where "everything else" is the real rule.
- **Derive, never hand-count.** Counts, index ranges and lookup tables come
  from the definition (`flat_enum!` gives `COUNT`, `ALL`, `from_index`;
  `OP_BACKEND_TABLE` is built by a `const` loop over `ALL`).
- **Tables are `const`**, built by `const fn` and checked by
  `const _: () = assert!(..);` items next to the code that relies on them
  (`backend.rs`, `cookie.rs`). Table invariants ("every row is non-empty")
  belong in a `const` block with a `while` loop where they can be.
- **Const-generic assertions are referenced** from every constructor
  (`let () = Self::VALID;`), or they never run (guide §4.2).
- **Make functions `const fn` whenever they can be** (`missing_const_for_fn`).
- **Newtypes and enums over primitives.** A slot index, a generation, a
  cookie, a backend and an operation kind are different types. No `bool`
  parameter where a two-variant enum would name the choice; no `u32` that is
  secretly an enum.
- **Lifetimes carry borrow obligations** (`TargetDescriptor<'fd>`). If an API
  can only be sound for part of a borrow, shape the API to that part instead
  of documenting a caveat (this is why submission is eager).
- **`#[must_use]`** on every value whose loss is a bug (tickets, operations,
  pure constructors and getters).
- **Lints are part of the contract** (§14). Fix the code. Where a lint is
  wrong for a specific item, use `#[expect(lint, reason = "...")]`, not
  `#[allow]`, so the suppression disappears when it stops being needed. Lints
  that fire inside proc-macro output (`bitbybit`) go on a small submodule with
  `#![allow(lint, reason = "<crate>-generated ...")]` and are re-exported.

## 4. Errors, options and panics

- **Normalise OS errors at the completion boundary** into `ErrorKind`,
  keeping the raw code in `Error::os_code`. New mappings go in `error.rs`
  only.
- **Immediate rejection and failure are different things.** `Rejected`
  returns the operation (or full `OpGraph`) intact; an accepted operation
  produces a `Completion` with a `TerminalOutcome` (`Completed`,
  `Canceled(CancelEffect)`, `Failed { error, effect }`) so partial, committed,
  uncertain and no-effect outcomes stay explicit. Keep rejection and failure
  apart in every new API.
- **`Option` for one reason of absence, `Result` for several** (guide §5.2).
  Name `# Errors` in the docs of every fallible public function.
- **Transactional failure:** a failed call leaves `self`, its outputs and its
  cursors unchanged. Validate first, then commit; return ownership on failure
  so a retry needs no clone.
- **Panics** are acceptable only for a broken internal invariant or a
  violated contract that no result could report, in a `#[cold]` helper
  carrying `#[expect(clippy::panic, reason = "..")]` (see
  `polled_after_completion` in `task.rs`). First try to restructure so the
  check produces the value (`let ... else`, reserve-then-commit,
  `NonZero::new`, `split_first_chunk`) instead of `unwrap`, `expect`,
  `unreachable!` or indexing, which the lints deny. `debug_assert!`
  is a tripwire for bugs elsewhere, never input validation.

## 5. Flat control flow

Early returns keep the happy path one indent deep:

- Use `bool::ok_or`/`ok_or_else` (`1.98`) + `?` for one-line boolean guards, and `bool::toggle()` (`1.100`) instead of `flag = !flag`.
- Use `let ... else` to unpack or leave, `if let`/`while let` chains (`1.88`) instead of nested blocks, and `if let` match guards (`1.95`, including chained `&& let` guards) inside `match` arms while keeping every crate-enum match exhaustive without `_` wildcards.
- Rely on Rust 2024 match ergonomics and destructuring: omit redundant `ref`/`ref mut`, borrow the scrutinee as `&mut` to bind its fields by mutable reference, and destructure slices/arrays via `split_first_chunk`, `slice::as_array::<N>` (`1.93`), `slice::array_windows::<N>` (`1.94`), `strip_circumfix` (`1.98`), `trim_prefix`/`trim_suffix` (`1.100`), and infallible `Result<T, !>` via `let Ok(v) = res` (`1.100`).
- Use `Option`/`Result::map_or_default` (`1.98`), `ControlFlow::{continue_ok, break_ok}` (`1.96`), `?` with `ok_or`/`map_err`, and `core::cfg_select!` (`1.95`) for flat target/OS selection.

Nesting stays within the `excessive_nesting` threshold (four, counting the `impl` block); deeper code becomes a named function (as the pool's `worker` and the engine's `offer` are). Keep `mut` to the smallest scope; take `&mut` only for the duration of a mutation.

## 6. Arithmetic, bit ops and casts

Every operation that can leave its type's range names its behaviour
(guide §7, §16.1):

| Intent | Rust |
|---|---|
| Sizes, offsets, anything derived from external input | `checked_*`, then `?` / `ok_or` |
| Ring indices, generations, counters | `wrapping_*` (or `Wrapping<T>`), compared by wrapping distance |
| Clamping by design | `saturating_*` |
| Mixed-sign unsigned diff / carry / nonzero ceil | `*_sub_signed` (`1.90`), `checked_signed_diff`/`carrying_add`/`borrowing_sub`/`carrying_mul` (`1.91`), `NonZero::div_ceil` (`1.92`) |
| Narrowing, sign change, wire byte → `bool` | `T::try_from(x)` (incl. `bool::try_from`, `1.95`), never `as` |
| Widening | `u32::from(x)`, `usize::from(x)` |
| Bit-pattern sign reinterpretation | `cast_signed()` / `cast_unsigned()` |
| Bit scan and isolation (`1.97`, `const`) | `lowest_one`, `highest_one`, `isolate_lowest_one`, `isolate_highest_one`, `bit_width` (on ints & `NonZero`); no inline `x & (x - 1)` / `x & x.wrapping_neg()` |
| Enum discriminant to index | one helper per enum (`flat_enum!`'s `index`) |

`arithmetic_side_effects` and `as_conversions` are denied (§14): there is no
bare `+ - * / <<` and no `as` outside the helpers named above, each of which
states why it cannot lose information.

## 7. Data-driven routing and dispatch

- Behaviour that varies per operation, protocol or backend is a table
  indexed by a flat enum, not an `if`/`match` chain spread through the
  driver. Routing is `OP_BACKEND_TABLE[kind] & active`, lowest bit first,
  falling through declining backends.
- Bit position in `BackendMask` is priority. Keep `Backend` and `BackendMask`
  in the same order; the `mask_and_enum_agree` test enforces it. `Inline`
  sits at bit 0 (bounded never-blocking work only); `CpuBound` (Rayon) sits
  above `BlockingPool` and declines unparallelizable work to it.
- Hardware/SIMD/offload features (AVX2, NEON, AES-NI, KTLS SW/HW, RDMA) are
  probed once at `Engine::scope` startup into a `HardwareCaps` bitmask and
  dispatched via startup-resolved tables, never ad-hoc feature checks in hot
  paths. High-level protocol ops (`Tcp`, `Udp`, `Quic`, `InfiniBand`, plus
  raw Layer-2 `AF_PACKET`/`AF_XDP` and `AF_CAN` where supported) lower
  through `(Protocol, BackendMask, HardwareCaps)` tables; per-socket kTLS
  falls back independently per TX/RX direction when `setsockopt` declines.
- Listener reuse policy is modeled as an intent enum (`ReuseMode`, e.g.
  `RestartSafe` vs `SharedPort`), not raw booleans or `SO_REUSEADDR` on
  Windows (where `SO_EXCLUSIVEADDRUSE` is required to prevent hijacking).
  `SharedPort` means the kernel also spreads connections, so it routes
  per system (`SO_REUSEPORT_LB` on FreeBSD) and is `Unsupported` where
  nothing spreads them (macOS).
- Charon covers operations, not descriptor options: `setsockopt`,
  `ioctl` and `fcntl` on a descriptor the caller owns stay the caller's
  (decision 42 in `docs/architecture.md`). On what charon creates, it
  applies typed setup in three tiers (decision 43, `docs/options.md`):
  results on both families, routed per system and `Unsupported` where
  none exists; one family, `cfg(unix)`/`cfg(windows)`; one system,
  `cfg(target_os)`. Each tier is `bitflags` plus typed fields; options
  the engine sets itself are in no tier. On what charon holds, raw
  `ioctl`, `fcntl` and `IORING_OP_URING_CMD` are opt-in operations
  (decision 44: `RawFcntl` T2 for commands in charon's table, else T3;
  `RawIoctl`, `RawUringCmd` T3); a feature they reach on several
  systems is a typed operation in the tiers above instead.
- All OS socket families (`AF_*`) and socket types (`Stream`, `Datagram`,
  `SeqPacket`, `Raw`, `Rdm`) follow the same three-tier `cfg` gating
  (decision 47, `docs/sockets.md`). Pair each family with its valid
  `(SocketType, protocol, address)` at the type-system rung (§1–§3), and
  never emulate an absent socket family over a non-socket interface such
  as `/dev/bpf*` or STREAMS `DLPI` (P10). Cross-process handle/fd and
  `HandleSource` buffer passing uses dedicated `SendHandles` and
  `RecvHandles` kinds (decision 48), lowering to `IORING_OP_SENDMSG`/
  `IORING_OP_RECVMSG` (`SCM_RIGHTS`), Unix readiness `sendmsg`/`recvmsg`,
  or Windows `WSADuplicateSocketW`/`DuplicateHandle`, and never fakes
  `SCM_RIGHTS` on Windows `AF_UNIX`.
- The active set contains only backends that have a driver in this build
  **and** passed their runtime probe. Never mark a backend active because the
  operating system has it.
- A new operation kind is added in one place (`SyscallOpKind`) and the
  compiler then demands its table row. A new submittable operation needs a
  `SyscallOp` variant, a `Done` variant, a `Held` variant, a `Request`
  variant and an opcode mapping, all enforced by exhaustive matches.
- When kinds differ only in data, use a table; when they differ in
  behaviour, an exhaustive `match` (which compiles to a jump table).

## 8. Ownership, memory and handles

- **Kernel-visible memory is owned by the engine from submission until the
  terminal completion.** No code path frees or hands out an in-flight buffer,
  including error paths, `Drop` and panics. If quiescence cannot be reached,
  leak; never free. Only a T2 or higher opt-in (§18) hands that obligation
  to the caller, through `unsafe`.
- **Whatever the kernel dereferences after `submit` returns lives in the
  operation's slot.** No raw pointers in public operation types (paths,
  addresses and out-structs are owned values). `SendHandles` and
  `RecvHandles` keep `msghdr`/`msg_control`, `HandleBuf` and a live
  reference to every sent descriptor in the slot until terminal
  completion (fixed-file indices apply only to the transport socket,
  never inside `SCM_RIGHTS`), adopt received descriptors as
  `OwnedDescriptor`s in `finish` (with atomic `MSG_CMSG_CLOEXEC` where
  supported), and transfer zero-copy cross-process buffers strictly
  through `HandleSource` (never exposing peer-writable memory as safe
  `CpuAccessible`/`CpuWritable`, P1).
- **Handles are index + generation**, never pointers or references between
  entities. A stale handle must miss rather than alias a reused slot
  (`Slots`, `CompletionCookie`, `ResourceId`).
- **A borrowed descriptor is only used while its borrow is alive.** A backend
  that acts after `submit` returns holds its own reference: io_uring's file
  reference, a duplicate (`Target::persist`, `Target::duplicate`), or the
  engine's registered descriptor. Staged (`queue`) and linked
  (`submit_chain`) operations take `SyscallOp<'static, S>`, which keeps
  short borrows out at compile time; DAG chains follow the same rule.
- **Windows pipes and sockets require explicit registration.** Associating a
  handle with IOCP is permanent; never register handles implicitly on submit.
- **`Inline` ops must never block.** Probing for non-blocking, bounded
  runtime must be conservative (e.g. proven device numbers such as
  `/dev/null`, `/dev/zero`, `/dev/full`); unknown character devices decline.
  `Bind` and `Listen` run `Inline` only on proven O(1) IP sockets
  (`AF_INET`/`AF_INET6`); non-IP families (`AF_UNIX` filesystem paths,
  `AF_XDP` NIC queue attach, `AF_ALG` kernel module load, `AF_PACKET`,
  `AF_CAN`, `AF_NETLINK`, etc.) decline `Inline` conservatively (P6).
  Outside an opt-in tier (§18): a `Quirks` flag naming P6 may lift it.
- **Declining is side-effect free.** A driver returns `Start::Declined` only
  if nothing happened, so the next backend can be offered the same operation.
- **Capacity is explicit and exhaustion is a return value.** Admission is
  bounded (`Engine::capacity`); a full engine returns `Busy` with the
  operation or graph intact. No unbounded queues, no silent truncation, and
  a full backend never spills into a slower one.
- **A limit is a refusal, never damage.** An accepted operation that meets
  a system limit (descriptors, mappings, locked memory) fails with
  `LimitReached` and `NoEffect`, leaving every state it touched as it was;
  a limit charon counts itself is `Busy` at submit. Where a limit's
  failure cannot be made `NoEffect`, the default refuses the route and a
  T1 flag may accept the damage (§18; decision 37 in
  `docs/architecture.md`).
- **Falling down the backend chain is routing, not a fallback to report.**
  A backend that is missing, fails its probe or fails to start because of
  the environment (no kernel support, a seccomp or sysctl refusal, a
  resource limit; io_uring refused, so epoll is primary) leaves the next
  backend to take the operation, silently; that is the design of the chain.
  A `Config` that no backend could honour as given is rejected by
  `Engine::scope` with `InvalidInput`, never routed around.
- **A backend takes an operation only if it keeps every guarantee the
  operation names.** An operation that names a mechanism (`SendZeroCopy`)
  runs only where that mechanism exists and is `Unsupported` elsewhere;
  socket families and zero-copy socket modes (`SendZeroCopy`, `AF_XDP`,
  `AF_PACKET`, `AF_CAN`, non-stream `AF_UNIX` on Windows) are `Unsupported`
  or compile-gated where absent rather than degraded or emulated (P10).
  One that names a result (`MemAdvise`, a future `TlsSend`) may run on any
  backend that delivers it. Degrading an operation (a copying send for a
  zero-copy one) needs the user's opt-in (§10, §18), on any backend.
  Silent is not hidden: `Engine::active_backends` and `Engine::supports`
  report where the chain landed, and `Config::with_backends` keeps a
  caller off the backends it forbids.
- **Reserve room for terminal results.** Any change to how many completion
  entries an operation (including zero-copy `NOTIF` or multishot nodes) can
  produce must keep the in-flight cap consistent with the completion queue
  size. Multishot streams (`IORING_CQE_F_MORE`) keep their slot occupied
  until the terminal CQE without `F_MORE`, replenish provided buffer rings
  only when downstream consumers release buffer tokens, and preserve stream
  ordering across parallel `CpuBound` DAG stages.
- **Allocate at start-up, not per operation.** A collection with a
  constant bound is a `heapless` type, with no allocation at all; one
  sized at run time follows this rule. Everything sized by the
  engine's capacity is allocated in `Engine::scope` (see "Memory" in
  `docs/architecture.md`). Per-operation driver state goes in a
  `slots::BySlot` indexed by the operation's slot, never in a hash map; a new
  per-operation allocation needs a comment saying why.
- **Reserve, then commit.** Slots are reserved (`Slots::vacant`) atomically
  for an operation or entire `OpGraph` before any backend sees it, and filled
  infallibly once accepted, so an accepted buffer can never be handed back or
  dropped. Buffers handed between DAG nodes remain engine-owned inside the
  slot/resource table across edges.
- **Keep allocator metadata separate from managed memory.** Virtual and
  device memory allocators — as well as zero-copy socket rings such as
  `AF_XDP` UMEM and `PACKET_MMAP` over `Slab`/`Reservation`/`KernelSource`
  — store all free lists, `GranuleOrder` extent
  alignment, sparse bindings and generation tags (`RegionId`) in host
  metadata; never write allocator headers inside managed memory. Align
  commit/decommit and `MemAdvise` ranges to the region's `GranuleOrder` to
  avoid splitting large folios, and gate CPU byte access behind
  `CpuAccessible` / `CpuWritable` capability traits so unmapped,
  uncommitted, read-only or device-local buffers cannot be dereferenced
  or stored to from CPU code (`compile_fail` doctested).
- **Document ownership at every boundary:** who owns the memory, until when,
  and what cancellation does to it.

## 9. `unsafe`

- Keep `unsafe` in boundary modules: `buf.rs`, `slab.rs` (`KernelSource`
  and `MemorySource` for slices, unmapping), `vm.rs` (the same for committed granules,
  releasing the reservation, the engine's borrow of it), `path.rs` (kernel-read paths, kernel-written metadata and signal records, worker-written addresses), `options.rs` (`setsockopt`, `WSAIoctl`, `bpf(BPF_MAP_UPDATE_ELEM)` and `mmap` of the reuseport load counter, decision 43), `cpu.rs` (the CPU copy between two in-flight buffers, which a `KernelSource` never becomes a slice for), `sys/` and `pool.rs`, plus the engine's calls
  into the in-flight typestate transitions and its registration of
  reservations (`engine.rs`).
  Each opts in with `#![allow(unsafe_code, reason = "..")]`; adding a module
  to that list needs the same justification. The planned opt-in modules
  `hazmat.rs` (T3, `cfg(charon_hazmat)`) and `unsound.rs` (T4,
  `cfg(charon_unsound)`) join the list when they are written (§18).
  Every block has a `// SAFETY:` comment that states the specific fact relied
  on, and holds one unsafe operation; every `unsafe fn` and `unsafe trait`
  has a `# Safety` section stating the caller's obligation.
- **Contain it:** one unsafe constructor or contract, safe methods on top.
  An `unsafe trait` contract (`OpaqueSource`, `KernelSource`, `HandleSource`, `MemorySource`, `CpuAccessible`, `CpuWritable`) lists every property the safe
  code assumes, including behaviour across moves and threads.
- Try type tricks before `unsafe`: `#[repr(transparent)]` newtypes, niches
  (`NonNull`, `NonZero`), `MaybeUninit` slice helpers (`write_copy_of_slice`,
  `assume_init_ref`/`mut`/`drop`, `1.93`) and `core::array::from_fn`,
  `NonNull` provenance helpers (`from_ref`, `from_mut`, `without_provenance`,
  `1.89`), `UnsafeCell` accessors (`as_ref_unchecked`, `as_mut_unchecked`,
  `1.100`), `core::mem::DropGuard` (`1.100`) for unwind-safe cleanup, tokens
  and brands; hint cold slow paths with `core::hint::cold_path` (`1.95`).
- Do not hold a `Box`, `Vec` or reference to memory the kernel also points at;
  moving them invalidates derived pointers. Hold a raw pointer and free it in
  `Drop` (see `Heap`).
- `unsafe impl Send`/`Sync` always carries a `// SAFETY:` explaining the
  exclusion (see `pool::Job`).
- Every claim about kernel behaviour that soundness depends on is pinned by a
  test that would fail if the claim were false
  (`target_may_be_closed_once_submitted`). Outside an opt-in tier (§18):
  a T3 route rests on a claim no test can pin and is reported as
  unverified; a T4 route ships the proof that the claim is false and a
  reproducer instead.
- Extern declarations come from `rustix` and `windows-sys`, and from `libc`
  on Linux and the kqueue targets only where `rustix` has no call
  (`signalfd`, `pthread_sigmask`, `sigtimedwait`, `sigpending`, `sigwait`,
  `getaddrinfo`, `freeaddrinfo`, `fcntl(F_KINFO)` on FreeBSD (a socket's
  identity, `sys/user.h`'s `kinfo_file` mirrored in `unix.rs`),
  `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)` on macOS (the same, XNU's
  `socket_fdinfo` mirrored in `unix.rs`),
  `fcntl(F_PUNCHHOLE)` on Apple systems for `Fallocate(PunchHole)`,
  `prctl(PR_SET_VMA_ANON_NAME)`, whose
  `rustix` wrapper takes the range as a slice, and `read`, `pread`, `write`, `pwrite`,
  `preadv2`, `pwritev2`, `recv`, `send`, where `rustix` takes only slices
  and a `KernelSource` must never become one);
  wrap each call in a safe function that converts return codes to `Error`
  and ties lifetimes to the borrowed arguments. `#[repr(C)]` types only on that boundary.

## 10. Kernel ABI and wire layouts

- Treat data coming back from the kernel as untrusted bytes with a version
  you do not control. **Never read a kernel-written field as a Rust `enum`**:
  a newer kernel reports values the enum lacks, which is undefined behaviour.
  Use an own `#[repr(C)]` struct with integer fields and convert explicitly
  (see the probe layout in `sys/uring.rs`).
- Use `rustix` types and calls first; add `linux-raw-sys` or a hand-written
  `#[repr(C)]` layout only for what `rustix` lacks, with the kernel header it
  mirrors named in a comment. Assert layout assumptions with
  `const _: () = assert!(size_of::<..>() == ..)`. Non-IP `sockaddr_*`
  layouts, CAN frame structs (`can_frame`, `canfd_frame`, `canxl_frame`),
  Netlink/`AF_ROUTE` headers, `cmsg` control records (`cmsghdr`,
  `SCM_RIGHTS` with `CMSG_SPACE`/`CMSG_LEN`, `SO_TIMESTAMPING`,
  `SO_TXTIME`/`SCM_TXTIME`, `AF_ALG`) and Windows `WSAPROTOCOL_INFOW`
  follow the same rule (`rustix`/`windows-sys`/`libc` first, otherwise
  `#[repr(C)]` integer layouts with size assertions, never Rust enums).
- Bit-packed values are `bitbybit` bit fields with a layout test
  (`cookie.rs`); flag sets are `bitflags`, decoded from received data with
  `from_bits` (unknown bits rejected) unless a protocol says to ignore or keep
  them. No hand-written shifts and masks outside those definitions.
- Feature availability is probed at runtime (`IORING_REGISTER_PROBE`), never
  inferred from a kernel version.
- **Quirks are the user's choice.** Kernel behaviour that charon can only
  absorb at a cost (waiting without bound, leaking, copying, falling back,
  refusing) is a quirk. It gets an entry in `docs/quirks.md` (behaviour,
  threatened promise, options, default and why, pinning tests) and, where
  more than one answer is acceptable, a flag in `quirks::Quirks`
  (`bitflags`, in `Config::quirks`), with a typed `Config` field beside it
  if the choice needs a value (a `Duration`, or a `bitbybit` field for
  several small ones). The empty set is the default, and each default keeps
  the documented guarantees exactly; a flag opts into the alternative, so a
  new quirk never changes an existing configuration. Both sides are tested
  against the real kernel. A limit charon refuses by default (an error, a
  reported capacity) is listed there too, with the opt-in tier (§18) that
  lifts it; an alternative that gives up memory safety is not a flag but
  an `unsafe` opt-in (T2 and above).
- Platform-specific code is behind `cfg` at module level, not sprinkled
  through shared modules. Outside an opt-in tier (§18), do not weaken a
  guarantee to make a backend fit: if a backend cannot meet the contract,
  the operation is `Unsupported` there or gets an explicit, documented
  adapter; the weaker route is offered only behind an opt-in.

## 11. Concurrency

Share nothing by default. An engine and its drivers belong to one thread and
are neither `Send` nor `Sync`; cross-thread work goes through an explicit
message or wakeup mechanism, not shared mutable state.

- **Name the ordering on every atomic access.** `Release`/`Acquire` pairs for
  publication, with a comment naming the partner access; `Relaxed` only for
  statistics. Ring head and tail use atomics because the kernel is the other
  party, not because user threads share them.
- **No implicit global state** (guide §10). What belongs to the whole
  process, not to one engine (today: the Windows console handler's
  blocked and pending signals, armed waits and ports, whether
  Winsock is started, the sockets registration made non-blocking
  with how many registrations need them so, the hardware probe's
  result, and whether rayon's global pool was started), lives in a
  `ProcessControlBlock`: private interior-mutable fields, `const fn
  new()`, allocated by the user (a `static`, or the stack) and passed to
  every engine by shared reference (`Engine::scope`). Its documentation
  says every engine of the process must get the same block; engines on
  different blocks disagree about state the system has once and behave
  erratically. No `static`, `OnceLock` or `thread_local!` holds state in
  the library. The one exception besides the next is rayon's global pool
  (`rayon` feature, `CpuBound`), ruled by the user to cut context
  switches (journal `COMPLETION-ENGINE:0155`): it is rayon's state, not
  charon's; the block records that the first engine started it. The one exception is a system callback without a context
  argument (the console handler): it reaches the block through one
  `static` pointer, set once by a call that takes `&'static self`
  (blocking signals); a different block is then rejected.
- **Atomics are `portable_atomic`**, so the user picks the backend through
  its features (`std` in most cases). Atomics whose other party is the
  kernel (the io_uring ring head, tail and flags) stay
  `core::sync::atomic` (which also provides `try_update`/`update` (`1.95`),
  `from_mut`/`from_mut_slice` (`1.98`), and `AtomicPtr::fetch_ptr_add`/`fetch_byte_add`
  (`1.91`)); a lock-based fallback would be invisible to it. Where an `RwLock`
  writer needs to yield exclusive access while retaining a read lock, use
  `RwLockWriteGuard::downgrade` (`1.92`).
- **Interior mutability, in order:** an atomic; a `crossbeam` structure
  (`crossbeam-queue`, `crossbeam-utils`); a small hand-written lock-free
  structure on `portable_atomic`, checked with `loom` and Miri; a lock
  only where state must change together with a decision made under it,
  then read-mostly (`RwLock`) where readers outnumber writers. Not the
  `lockfree` crate (RUSTSEC-2026-0284, unmaintained).
- **`static mut` only in tests** (guide §10): declared in a plain block
  directly in a `#[test]` function body, never in a helper, the
  `&'static mut` synthesised with `&raw mut` and returned from the block
  (a tuple for several), with a `// SAFETY:` naming the fact it rests on:
  the harness runs each test function once. The library has no entry
  function, and rule one leaves it no process state of its own, so the
  pattern has no place there.
- **Worker threads are scoped** (`std::thread::scope`), spawned inside
  `Engine::scope`, and borrow engine-wide state instead of sharing it through
  `Arc`. Anything a worker touches lives outside the scope closure.
- **Jobs and results travel over `crossbeam-channel`.** The engine keeps the
  only job sender, so dropping the engine (also while unwinding) disconnects
  every worker and the scope can join.
- **Post, then notify.** A worker (in `BlockingPool` or `CpuBound` Rayon
  tasks) sends its result and only then triggers the primary driver's
  notifier; the engine resets the notifier before reading the result channel.
  Changing either order reintroduces a lost wakeup.
- **`CpuBound` (Rayon) tasks share the scope invariant.** Any Rayon task
  touching `RawBuf` must be scoped or barriered inside `Engine::scope` so
  teardown cannot exit while a task still accesses in-flight memory (leak if
  quiescence fails; never free early). Tasks on the global pool are
  `'static`: they own their event sender and the engine's `RemoteShared`,
  and `CpuPool`'s `Drop` waits for every copy whose event the engine has
  not received.
- **Nothing in the blocking pool may block indefinitely.** Workers only get
  storage descriptors or bounded unparallelizable work; a new pool operation
  must justify why it always terminates. Outside an opt-in tier (§18): a
  `Quirks` flag naming P8 may let the pool take work that can block
  (all socket families, not only IP), and teardown then waits for it.
- Never hold a `RefCell` borrow across a call into foreign code (wakers are
  called after the borrow ends).
- New lock-free code beyond channels, `crossbeam` structures and
  single-writer state is model-checked with `loom` and run under Miri.

**The state machine is the API; async is a layer** (`docs/architecture.md`,
"Layers"):

- New capabilities — including DAG orchestration, KTLS/protocol lowering,
  and `CpuBound` dispatch — land in the engine first, as explicit calls
  (`submit`/`submit_graph`/`cancel`/`reap`/`wait`) that do bounded work and
  return. `task` and feature-gated executor adapters (`tokio`, `async-io`,
  etc.) sit on top of the engine and its primary readiness/wakeup hooks.
- The async layer and executor adapters own no buffers, make no ownership or
  cancellation decision of their own, keep the engine `!Send + !Sync` on
  its shard, never block inside `Future::poll` (only the explicit
  `turn(true)` and `block_on` wait, as `Engine::wait` does), and start
  nothing lazily: an operation is in flight from `submit`, not from the
  first poll.
- Tests for engine behaviour drive the state machine directly; `task` tests
  cover only the mapping (waking, dropping, completion before first poll).

## 12. Dependencies

Use `core`, then `std`, then a crate. A crate is added only if it closes a gap
in the language or improves ergonomics significantly; say which in a comment
next to it in `Cargo.toml`. Enable features one at a time, with
`default-features = false` where the crate allows it, and check
`cargo tree -d --target all` for duplicates after adding one.

| Crate | Gap it closes |
|---|---|
| `rustix` | Typed, `errno`-free syscalls on Unix (direct on Linux), io_uring and kqueue bindings |
| `windows-sys` | Raw Win32/NT bindings without wrappers |
| `crossbeam-channel` | Bounded MPMC channels for the pool |
| `bitflags` | Flag-set types |
| `bitbybit` + `arbitrary-int` | Bit fields with width-checked `uN` types |
| `portable-atomic` | Atomics whose backend the user picks through features (§11); `core`'s fix it |
| `heapless` | Collections whose bound is a constant, with no allocation (guide §10): `AddrBuf`'s addresses, the UTF-16 host of a Windows lookup |
| `rayon` (optional, `rayon` feature) | Work-stealing threads that split one copy across cores, for `CpuBound`; `std` has no such pool |
| `libc` (Linux, kqueue targets) | `signalfd(2)`, `pthread_sigmask(3)` and `sigtimedwait(2)` (`sigpending`, `sigwait` on Apple systems), which `rustix` lacks (`SignalWait`); `getaddrinfo(3)`, which `rustix` lacks and `std` wraps losing its errors (`ResolveDns`); `prctl(PR_SET_VMA_ANON_NAME)`, whose `rustix` wrapper takes the range as a slice (decision 37); `fcntl(F_KINFO)` on FreeBSD and `proc_pidfdinfo(3)` on macOS, a socket's identity, which `rustix` lacks (decision 38, Q8); byte transfers through a raw address, since `rustix` takes only slices and a `KernelSource` must never become one |

Planned optional crates (architecture decisions 22–23), each behind its own
feature: `quinn-proto` (`quic`), RustCrypto `aes-gcm`,
`chacha20poly1305` and `sha2` (`crypto`), `tokio` and `async-io` (adapters).
`bbqueue` is a candidate for byte streams with one writer and one reader
(protocol receive framing, `CpuBound` byte pipes), not for any queue
today (decision 29). Never write cryptographic primitives in this crate.

Not allowed: `anyhow`/`eyre` (they erase error types), `lazy_static` /
`once_cell` (`std` has `OnceLock`/`LazyLock`, and §11 keeps state out of
statics anyway), `cfg-if` (use `core::cfg_select!`, `1.95`), `scopeguard`
(use `core::mem::DropGuard`, `1.100`), `itoa` (use `core::fmt::NumBuffer` +
`format_into`, `1.98`), and crates pulled in for a macro you could write in
ten lines. Optional capabilities (`rayon` for `CpuBound`,
runtime crates for executor integrations, protocol/RDMA crates) must stay
behind opt-in Cargo features (`default-features = false`, off by default) so
the core router remains minimal. Dev-only tools (`proptest`, `trybuild`,
`loom`, the last only under `cfg(loom)`) are dev-dependencies, as is `linux-raw-sys` (Linux only, already
in the tree through `rustix`): its io_uring opcode list is what the
coverage inventory test checks itself against. Kani is a cargo subcommand with its own
toolchain, not a dependency; its only trace in `Cargo.toml` is the
`check-cfg` entry for `cfg(kani)`.

## 13. Naming, derives and documentation

- Follow the Rust API Guidelines: `as_` (cheap borrow), `to_` (expensive or
  owned), `into_` (consuming), `try_` (fallible), `checked_`/`wrapping_`/
  `saturating_` (arithmetic policy). A suffix means the same contract
  everywhere.
- Prefer `From`/`TryFrom` over ad-hoc conversion functions, and generics over
  `dyn` unless code size has been measured.
- Keep items `pub(crate)` unless they are part of the public API
  (`unreachable_pub`).
- **Derive every trait that is semantically true** (guide §18): plain values
  `Debug, Clone, Copy, PartialEq, Eq, Hash` (plus `Ord` for keys); error and
  event types the same; capability tokens and owners of buffers `Debug`
  only. Lock a type's trait contract in with a `const` assertion next to it
  when downstream code relies on it.
- Public API follows guide §14 and §14.1: thin generic shells over
  non-generic cores, object-safe or sealed traits, `Error` is
  `Send + Sync + 'static`, and removing a derive or an auto trait counts as a
  breaking change. Optional features (`rayon`, executor adapters) are
  additive only: they add a backend or an adapter and never change an
  existing signature.
- Unsafe code is unwind-safe (guide §12.1): unwinding is kept (§0), so state
  is committed after the last call that can panic. Field drop order that
  soundness relies on is written next to the fields or enforced by an
  explicit `Drop`.
- Public items are documented (`missing_docs`); docs state contracts
  (ownership, errors, panics, safety), not restatements of the signature.
  Doctests are tests.

## 14. Lints

The guide's baseline (guide §2.1) is enforced in `Cargo.toml` and
`clippy.toml`, with the departures in §0. In short:

- **Denied:** `unsafe_code` (boundary modules opt in with a reason),
  `unsafe_op_in_unsafe_fn`, `private_bounds`, `private_interfaces`,
  `unused_must_use`; clippy `unwrap_used`, `expect_used`, `panic`,
  `unreachable`, `indexing_slicing`, `arithmetic_side_effects`,
  `as_conversions`, the `cast_*` family, `undocumented_unsafe_blocks`,
  `multiple_unsafe_ops_per_block`, `mem_forget`, `disallowed_types`,
  `disallowed_methods`, `let_underscore_must_use`, `missing_panics_doc`;
  rustdoc `broken_intra_doc_links`, `private_intra_doc_links`.
- **Warned, kept at zero:** clippy `pedantic`, `missing_docs`,
  `missing_const_for_fn`, `missing_copy_implementations`,
  `std_instead_of_core`/`std_instead_of_alloc`, `wildcard_enum_match_arm`,
  `excessive_nesting`, and the rest of the baseline.
- **Configured:** `unexpected_cfgs` knows `cfg(kani)`, the proof
  harnesses' cfg (`build.rs` adds `cfg(kqueue)`).
- **Profiles:** `overflow-checks = true` in dev and release.

Patterns the lints push towards, already in use:

- A deliberately ignored `Result` is `result.ok();` with a comment saying why
  it can be ignored, never `let _ =`.
- A cast goes through `num::usize_from` or the enum macro's
  `discriminant`/`index`; a table lookup through `Kind::pick`.
- An "impossible" case is restructured away (reserve-then-commit, a
  `let ... else`) before reaching for `unreachable!`; a remaining panic sits
  in a `#[cold]` helper with an `#[expect(clippy::panic, reason)]`.
- `wildcard_enum_match_arm` exceptions are only for foreign non-exhaustive
  enums (`io::ErrorKind`, rustix's `EventFilter`), stated with `#[expect]`.

When a lint's setting changes, update this section and the override table
(§0) in the same change.

## 15. Verification

- **Every invariant gets a positive test and a negative control.** For type
  rules the control is a `compile_fail` doctest; for runtime rules it is a
  test that exercises the rejection path (full table, stale key, cancelled
  operation, error from the kernel).
- **Table changes are pinned.** Tests list the operations with no route for
  each realistic active set, so stranding one fails loudly.
- **Test boundaries:** empty, full, zero capacity, wrap-around, stale
  generation, completion before first poll, drop while in flight, panic
  inside the scope. Assert that state is unchanged after every failure.
- **Concurrency:** stress loops for every wakeup and cancel race (see
  `pool_results_always_wake_the_engine`); `loom` for new lock-free code.
- **Both profiles:** `cargo test` and `cargo test --release`.
- **Proofs:** a property that must hold for every value of a pure input
  (a decoder, an index computation, a table's free list) gets a Kani
  harness, and the harness gets a negative control: break the code, see
  the proof fail, restore it. Proofs start from any valid state and apply
  one operation rather than enumerating sequences; bounds the solver needs
  are constants with a comment (`docs/verification.md`).
- **Optional, when the code calls for it:** `proptest` against a reference
  model, `cargo mutants` (every new test kills at least one mutant),
  `cargo fuzz` on anything that decodes kernel or wire data.
- **Be truthful in reports.** State what was run, on which target, and what
  was not (Miri, other operating systems). Estimates in
  `docs/architecture.md` (coverage percentages, performance claims) are
  quoted as estimates until measured here.
- **Measure before optimising.** Batching, registered buffers and `SQPOLL`
  are hypotheses about this workload until benchmarked; keep the simple,
  sound path as the baseline.

## 16. Style

- `rustfmt` defaults plus `rustfmt.toml`; no manual formatting.
- Language and library features up to Rust 1.100 are permitted (guide §0,
  `rust-version = "1.100"`). Prefer the newer form where it is more
  ergonomic, more type-safe or shorter (`if let` chains, `if let` match
  guards (`1.95`), Rust 2024 match ergonomics and slice/array destructuring via
  `as_array`/`array_windows`, `core::cfg_select!`, `bool::ok_or`/`toggle`,
  `Option`/`Result::map_or_default`, stabilized `!` with `let Ok(v) = res`,
  `1.97` bit ops `lowest_one`/`highest_one`/`isolate_lowest_one`/
  `isolate_highest_one`/`bit_width`, `core::mem::DropGuard`, `core::range`
  `Copy` ranges, `core::assert_matches!`, `cast_signed`, `is_none_or`,
  inferred const `[0; _]`, inline `const` blocks); do not keep an older
  idiom for a lower MSRV.
- Do not commit unless asked.
- Major features go on `feature/<slug>`, branched from `main`. Push and
  merge only when asked. A pull request opens as a draft
  (`gh pr create --draft`) and is marked ready only when asked; after
  the merge, the source branch is deleted, on GitHub and locally
  (`gh pr merge --merge --delete-branch`).

## 17. Review checklist

- [ ] Every invariant sits on the highest possible rung (§1); properties
      over all values of a pure input have a Kani proof (§15).
- [ ] States are typestates with sealed markers; misuse is proven to fail to
      compile (§2).
- [ ] Tables are `const` and derived; matches on crate enums are exhaustive
      (§3, §7).
- [ ] Failures leave state unchanged; rejection and failure stay distinct (§4).
- [ ] Flat control flow (`let ... else`, let chains, `if let` match guards,
      destructuring, `cfg_select!`, `map_or_default`) and no unexplained
      panics, `as` casts, inline bit-hacks, or bare arithmetic on external
      values (§4–§6).
- [ ] In-flight memory stays with the engine (including across DAG edges);
      descriptors outlive their use; Windows pipes/sockets require explicit
      registration; `Inline` never blocks; declining is side-effect free (§8).
- [ ] `unsafe` has one operation per block and a `SAFETY` comment; kernel
      claims are pinned by tests (§9).
- [ ] Kernel data is read through integer layouts, never as Rust enums (§10).
- [ ] A new quirk has a `docs/quirks.md` entry, a `Quirks` flag where users
      have a choice, a guarantee-keeping default and tests on both sides (§10).
- [ ] A new opt-in route is classified by the §18 test, sits behind its
      tier's gate, names the promises (P-ids) it gives up, and has its
      row in `docs/quirks.md`; the default without it is unchanged (§18).
- [ ] No implicit global state: process-wide state is in the
      `ProcessControlBlock`; `static mut` only in `#[test]` bodies;
      atomics are `portable_atomic` (kernel-shared ones excepted);
      lock-free before locks, `RwLock` before `Mutex`; const-bounded
      collections are `heapless` (§11, guide §10).
- [ ] Atomics name their ordering; post-then-notify holds for both
      `BlockingPool` and `CpuBound` (Rayon); neither pool outlives
      `Engine::scope` or blocks forever; new behaviour lands in the engine
      before the async/executor layer (§11).
- [ ] New dependencies name the gap they close and keep optional backends or
      runtime integrations feature-gated (§12).
- [ ] Every engine behaviour is tested on each applicable Linux and macOS
      primary in both profiles. FreeBSD and IOCP receive cross-target checks
      (§15).
- [ ] `docs/architecture.md`, `docs/quirks.md`, `docs/options.md`,
      `docs/sockets.md` and the lint section (§14) are up to date.

## 18. Opt-in tiers

Charon aims to cover every asynchronous and system-call interface of the
operating systems it targets, with no hole. Where an operation cannot run
under the full contract (`docs/architecture.md`, "Contract", promises
P1–P10), charon offers it behind an opt-in that says which promise it
gives up and why, instead of refusing it as policy. Ruled by the user:
"cover 100% of the various OS async/syscall API without hole, but with
the caveat of letting the user opt-in to breakage and document why it
breaks". The design is decision 27 in `docs/architecture.md`.

*Status:* the policy and the classification exist: `charon::coverage`
(`src/coverage.rs`) holds a `Cell` for every operation kind and backend,
shown as the matrix in `docs/coverage.md`. Of the opt-ins, T1 exists
in code (the `Quirks` flags), and of T2 one route: `vm::Vouch` on
`MemMap`, a CPU view of any regular file (decisions 35, 45). `NeedsOptIn`,
`IoBuf<S, Unchecked>` (reserved for T3 and for any T2 route that hands
an in-flight buffer to the caller), the `charon::hazmat`
and `charon::unsound` modules and their `cfg`s are planned names; until
they land, every route this section describes that is not built is
refused as it is today.

### The default is the contract

With no `Quirks` flag set, no `unsafe` opt-in called and no opt-in `cfg`,
every promise holds exactly and every existing configuration keeps its
behaviour. An opt-in never changes what code that does not take it does.

### Tiers

| Tier | What it gives up | Gate | Proof of the route |
|---|---|---|---|
| T1 | One or more named promises (P2–P10), never memory safety (P1) | A `Quirks` flag (with a typed `Config` value if needed) | Both sides tested against the real kernel |
| T2 | Memory safety, or a state the caller set up through the types (a pinned slab), unless the caller keeps a stated obligation | An `unsafe fn` and, where the buffer leaves the engine's ownership, its own state `IoBuf<S, Unchecked>` | The obligation proven sufficient (Kani, or Lean for the input predicate); sound inputs proven where possible |
| T3 | Soundness rests on a claim no type, proof or test here can establish (hazmat) | `unsafe` plus `--cfg charon_hazmat`, items in `charon::hazmat` | Reported as unverified; the unverifiable claim is named |
| T4 | Provably unsound for some input it accepts, because of an OS bug or design defect | `unsafe` plus `--cfg charon_unsound`, items in `charon::unsound` | A proof of the unsoundness and a reproducer, kept for reporting to the OS maintainers |

Gates escalate: each tier needs everything the tier below needs to be
visible in code review (a flag, then `unsafe`, then a build `cfg`).

Three further states complete a coverage cell's route; none is an
opt-in:

- **Planned:** the backend has a mechanism; charon has not built it yet.
- **Refused:** the backend has a mechanism, but every route through it
  gives up a promise, so charon refuses it unless the caller takes the
  opt-in recorded beside it (the pool and sockets, a copying send for a
  zero-copy one). A refused cell always names its opt-in. Ruled by the
  user: such cases "warrant their own, dedicated state", for transparency.
- **Absent:** the backend has no mechanism for it, with or without an
  opt-in.

Native routes keep every promise and need nothing.

### Classifying a route

Ask in order and stop at the first yes:

1. Is it unsound for some input it accepts, and can that be proven? **T4.**
2. Does its soundness rest on behaviour that no test, proof or type can
   pin here (foreign code, an unverifiable kernel claim)? **T3.**
3. Can it cause undefined behaviour (memory changing under a live
   reference, freed while the kernel can reach it), or does it contradict
   a state the caller set up through the types (`DontNeed` on a slab it
   pinned), unless the caller keeps a condition? **T2.**
4. Does it break a numbered promise? **T1**, naming each P-id.
5. Otherwise it is **Native**.

The tier can depend on the input. A cell records the worst case; a
predicate checked at submit may run inputs proven safe at a lower tier,
as `Inline` already accepts only proven devices. The predicate is a pure
function with a Kani proof (or a Lean proof of the model, tied to the
Rust by a Kani harness or test checking the same predicate). Example,
`MemAdvise` on a buffer that is not whole pages: advice that keeps the
bytes (`Cold`, `WillNeed`) only reaches neighbouring pages (T1, P10);
`DontNeed` empties the neighbour's memory (T2).

### Errors

- **`NeedsOptIn`** (planned `ErrorKind`): a route exists behind an opt-in
  the caller has not taken. The error names the tier and the way in.
- **`Unsupported`**: no route exists, because it is Planned or Absent
  (the coverage matrix says which), or it is Refused and its opt-in is
  not built yet, or it is the kernel's own answer
  (`ENOSYS`, `EOPNOTSUPP`, `ERROR_NOT_SUPPORTED`).

### Rules a tier may set aside

Each of these rules carries "outside an opt-in tier (§18)" where it is
stated. Nothing else may be set aside, at any tier.

| Rule | Lowest tier that may set it aside |
|---|---|
| §2 rule 4: unsound states unreachable from user code | T2 |
| §8 kernel-visible memory owned by the engine; leak, never free | T2 |
| §8 `Inline` never blocks (P6) | T1 |
| §8 a backend keeps every guarantee the operation names; no degrading (P10) | T1 |
| §9 boundary-module list | T3 (`hazmat.rs`), T4 (`unsound.rs`) |
| §9 kernel claims pinned by tests | T3 (unverified), T4 (shown false) |
| §10 do not weaken a guarantee to make a backend fit | T1 |
| §11 nothing in the pool blocks indefinitely (P8) | T1 |

### Setting the `cfg`s

A `RUSTFLAGS` environment variable replaces the flags in
`.cargo/config.toml`, dropping the hardening flags; do not use it in this
repository. Add the `cfg` on the command line instead, which cargo joins
with the configured list:

```sh
cargo --config "target.'cfg(all())'.rustflags=['--cfg=charon_hazmat']" test
```

`build.rustflags` does not work here: the `[target.'cfg(all())']` list in
`.cargo/config.toml` takes precedence over it. A crate that depends on
charon does not read charon's `.cargo/config.toml` at all; it sets the
`cfg` in its own cargo configuration or `RUSTFLAGS`. Once the gated
modules exist, the suite runs `clippy` and `check-targets` once more with
each `cfg` set.

### Verification by tier

- **T1:** both sides tested against the real kernel (§10, `docs/quirks.md`).
- **T2:** the `# Safety` obligation is stated, and the proof that it
  suffices is a Kani harness over the shipped code or a Lean proof of the
  input predicate's model tied to the Rust as above (`docs/verification.md`).
  On the ladder (§1) a Lean proof sits with Kani proofs, below lints.
- **T3:** reported as unverified, naming the claim that no test can pin.
- **T4:** the reproducer is undefined behaviour by design, so it stays out
  of `cargo test` and Miri: it lives in `examples/` or a separate task,
  next to the proof of unsoundness.

Every opt-in route gets a row in `docs/quirks.md` (the catalogue of
opt-ins) and, once the matrix exists, a cell in `docs/coverage.md`.
