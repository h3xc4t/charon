# AGENTS.md — Coding & Architecture Guide

`charon` is a completion-based (proactor) syscall router in Rust: operations
are described by a flat enum, submitted to an engine, and reported back as
completions, with buffer ownership tracked in the type system.

Design, invariants, open decisions and design decisions are in
`docs/architecture.md`. Read it before changing behaviour, and update it in the
same change.

## Layout

| Path | Holds |
|---|---|
| `src/state.rs` | Typestate markers and the sealing pattern |
| `src/buf.rs` | `IoBuf<S, St>`, `MemorySource`, `Heap` |
| `src/op.rs` | `SyscallOpKind`, `SyscallOp`, `Completion`, `Ticket<P>` |
| `src/backend.rs` | `Backend`, `BackendMask`, `OP_BACKEND_TABLE`, `candidates`, `select` |
| `src/cookie.rs` | 64-bit `CompletionCookie` bit field |
| `src/error.rs` | `Error`, `ErrorKind`, OS error mapping |
| `src/slots.rs` | Generation-checked slot table (crate-private) |
| `src/engine.rs` | `Engine`, `Config`: slot table, routing, registered files |
| `src/sys/mod.rs` | Driver contract (`Driver`, `Request`, `Start`, `Event`), `Primary`, `Notifier` |
| `src/sys/uring.rs` | Linux io_uring driver |
| `src/sys/epoll.rs` | Linux epoll driver (fallback) |
| `src/sys/kqueue.rs` | kqueue driver (macOS, FreeBSD, DragonFly; `cfg(kqueue)`) |
| `src/sys/iocp.rs` | Windows completion-port driver |
| `src/sys/unix.rs`, `src/sys/windows.rs` | Direct syscalls for the pool and readiness drivers |
| `src/pool.rs` | Blocking pool: scoped threads, `crossbeam-channel` |
| `src/timers.rs` | Deadline queue for drivers without kernel timers |
| `src/task.rs` | `Future` frontend |
| `src/macros.rs` | `flat_enum!` |
| `build.rs` | Emits `cfg(kqueue)` |
| `clippy.toml` | Interface names allowed bare in docs |
| `.cargo/config.toml` | Global rustflags (PIC, full RELRO, CFG), `check-targets` alias |

## Commands

Run all of these before calling a change done; every one must be clean.

```sh
cargo fmt --check
cargo clippy --all-targets          # zero warnings
cargo check-targets                 # clippy for Linux, Windows, macOS, FreeBSD; zero warnings
cargo test                          # unit, doc and compile_fail tests
cargo build --release
cargo doc --no-deps                 # zero warnings
cargo +nightly miri test --lib      # needs: rustup +nightly component add miri
```

- Engine and task tests issue real syscalls and are compiled out under Miri
  (`#[cfg(all(test, target_os = "linux", not(miri)))]`). Everything else must
  pass Miri.
- Engine and task tests run once per Linux primary (io_uring, epoll,
  pool-only). A new engine behaviour is tested on every primary it applies
  to.
- `check-targets` needs the targets installed (see `.cargo/config.toml`).
  Tests only run on Linux: report kqueue and IOCP code as *type-checked, not
  executed*.
- A `RUSTFLAGS` environment variable replaces the flags in
  `.cargo/config.toml`; do not set it for routine builds. The CPU is left at
  the target baseline; set `-Ctarget-cpu` in your own cargo config.

## 1. Typestates: mandatory

Any value whose set of valid operations changes over its life is a typestate,
not a struct with a status field and runtime checks.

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
  is denied. The pattern needs no lint suppression; do not add one.

  ```rust
  mod sealed {
      pub trait Sealed {}
  }
  pub trait BufState: sealed::Sealed {}
  ```

- **The carrier holds the state as `PhantomData<fn() -> St>`**, so the marker
  never affects `Send`, `Sync`, variance of owned data or drop checking.

### Rules

1. **Transitions consume `self` and return the new type.** No `&mut self`
   method changes what a value is allowed to do. A transition that can fail
   returns the original value in the `Err` (see `Engine::cancel`,
   `engine::Rejected`); it never drops it.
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
   buffers live in the engine and callers hold a `Ticket`.
5. **Tokens are not `Clone` or `Copy`** when holding one is what authorises an
   action (`Ticket<Running>` authorises exactly one cancel).
6. **Type-level state meets runtime storage in one place.** A table of mixed
   states is an enum of typed values (`Flight::Running(Held<S, Running>)`,
   `Flight::Canceling(Held<S, Canceling>)`), converted with the same consuming
   transitions. Do not replace it with an untyped flag.
7. **Every sealed trait and every forbidden transition has a `compile_fail`
   doctest**, and the reason it fails is checked once by hand (the expected
   error code, not just "does not compile").
8. **Keep states honest.** Add a state when a real invariant differs; do not
   add one for documentation value.

## 2. Compile time first

Prefer the earliest stage that can check an invariant:

```text
type system  >  const evaluation  >  lint  >  unit test  >  debug_assert  >  runtime error
```

- **Exhaustive `match` with no wildcard** on crate enums, so adding a variant
  is a compile error at every place that must decide (`backend::capable`,
  `SyscallOp::kind`). A `_` arm is allowed only for foreign or
  `#[non_exhaustive]` types, or where "everything else" is the real rule.
- **Derive, never hand-count.** Counts, index ranges and lookup tables come
  from the definition (`flat_enum!` gives `COUNT`, `ALL`, `from_index`;
  `OP_BACKEND_TABLE` is built by a `const` loop over `ALL`).
- **Tables are `const`.** Table construction and lookups are `const fn`;
  layout or range assumptions are `const _: () = assert!(..);` items next to
  the code that relies on them (`backend.rs`, `cookie.rs`).
- **Newtypes and enums over primitives.** A slot index, a generation, a
  cookie, a backend and an operation kind are different types. No `bool`
  parameter where a two-variant enum would name the choice; no `u32` that is
  secretly an enum.
- **Lifetimes carry borrow obligations** (`TargetDescriptor<'fd>`). If an API
  can only be sound for part of a borrow, shape the API to that part instead
  of documenting a caveat (this is why submission is eager).
- **`#[must_use]`** on every value whose loss is a bug (tickets, operations,
  pure constructors and getters).
- **Lints are part of the contract.** `private_bounds`, `private_interfaces`,
  `unsafe_op_in_unsafe_fn` and `clippy::undocumented_unsafe_blocks` are
  denied; clippy pedantic warns and the tree is kept at zero warnings. Fix the
  code. Where a lint is wrong for a specific item, use
  `#[expect(lint, reason = "...")]`, not `#[allow]`, so the suppression
  disappears when it stops being needed.
- **What cannot be checked statically is checked once, at the boundary**
  (kernel probe results, completion entries, cookie decoding), and converted
  into a type that makes the check unnecessary afterwards.

## 3. Data-driven routing and dispatch

- Behaviour that varies per operation or per backend is a table indexed by a
  flat enum, not an `if`/`match` chain spread through the driver. Routing is
  `OP_BACKEND_TABLE[kind] & active`, lowest bit wins.
- Bit position in `BackendMask` is priority. Keep `Backend` and `BackendMask`
  in the same order; the `mask_and_enum_agree` test enforces it.
- The active set contains only backends that have a driver in this build
  **and** passed their runtime probe. Never mark a backend active because the
  operating system has it.
- A new operation kind is added in one place (`SyscallOpKind`) and the
  compiler then demands its table row. A new submittable operation needs a
  `SyscallOp` variant, a `Done` variant, a `Held` variant and an opcode
  mapping, all enforced by exhaustive matches.

## 4. Ownership, memory and handles

- **Kernel-visible memory is owned by the engine from submission until the
  terminal completion.** No code path frees or hands out an in-flight buffer,
  including error paths, `Drop` and panics. If quiescence cannot be reached,
  leak; never free.
- **Whatever the kernel dereferences after `submit` returns lives in the
  operation's slot.** No raw pointers in public operation types (paths,
  addresses and out-structs are owned values).
- **Handles are index + generation**, never pointers. A stale handle must miss
  rather than alias a reused slot (`Slots`, `CompletionCookie`, `FileId`).
- **A borrowed descriptor is only used while its borrow is alive.** A backend
  that acts after `submit` returns holds its own reference: io_uring's file
  reference, a duplicate (`Target::persist`), or the engine's registered
  descriptor.
- **Declining is side-effect free.** A driver returns `Start::Declined` only
  if nothing happened, so the next backend can be offered the same operation.
- **Capacity is explicit and exhaustion is a return value.** Admission is
  bounded (`Engine::capacity`); a full engine returns `Busy` with the
  operation intact. No unbounded queues, no silent truncation, no hidden
  fallback to a slower path.
- **Reserve room for terminal results.** Any change to how many completion
  entries an operation can produce must keep the in-flight cap consistent
  with the completion queue size.
- **Document ownership at every boundary:** who owns the memory, until when,
  and what cancellation does to it.
- Allocation on the submit/reap path is a cost to justify. The slot table and
  free list reuse their storage; keep new per-operation state allocation-free
  where possible.

## 5. `unsafe`

- Keep `unsafe` in `buf.rs` and the drivers. Every block has a `// SAFETY:`
  comment that states the specific fact relied on; every `unsafe fn` and
  `unsafe trait` has a `# Safety` section stating the caller's obligation.
- An `unsafe trait` contract (`MemorySource`) lists every property the safe
  code assumes, including behaviour across moves.
- Do not hold a `Box`, `Vec` or reference to memory the kernel also points at;
  moving them invalidates derived pointers. Hold a raw pointer and free it in
  `Drop` (see `Heap`).
- Every claim about kernel behaviour that soundness depends on is pinned by a
  test that would fail if the claim were false
  (`target_may_be_closed_once_submitted`).

## 6. Kernel ABI and wire layouts

- Treat data coming back from the kernel as untrusted bytes with a version
  you do not control. **Never read a kernel-written field as a Rust `enum`**:
  a newer kernel reports values the enum lacks, which is undefined behaviour.
  Use an own `#[repr(C)]` struct with integer fields and convert explicitly
  (see the probe layout in `sys/uring.rs`).
- Use `rustix` types and calls first; add `linux-raw-sys` or a hand-written
  `#[repr(C)]` layout only for what `rustix` lacks, with the kernel header it
  mirrors named in a comment.
- Bit-packed values are `bitbybit` bit fields with a layout test
  (`cookie.rs`); flag sets are `bitflags`. No hand-written shifts and masks
  outside those definitions.
- Feature availability is probed at runtime (`IORING_REGISTER_PROBE`), never
  inferred from a kernel version.

## 7. Arithmetic

Every operation that can leave its type's range names its behaviour:
`checked_*` for sizes, offsets and anything derived from external input;
`wrapping_*` for ring indices, generations and counters, compared by wrapping
distance; `saturating_*` where clamping is the documented result. A bare
`+ - * <<` is for cases where staying in range is evident from the surrounding
code. Conversions use `try_from` or `From`; `as` is for provably lossless
casts and enum discriminants.

## 8. Errors and platform differences

- Normalise OS errors at the completion boundary into `ErrorKind`, keeping the
  raw code in `Error::os_code`. New mappings go in `error.rs` only.
- Immediate rejection (`Rejected`, operation returned intact) and a failed
  accepted operation (`Completion` with `Err`) are different things; keep them
  different in every new API.
- Do not weaken a guarantee silently to make a backend fit. If a backend
  cannot meet the contract, the operation is `Unsupported` there or gets an
  explicit, documented adapter.
- Platform-specific code is behind `cfg` at module level, not sprinkled
  through shared modules.

## 9. Concurrency

Share nothing by default. An engine and its drivers belong to one thread and
are neither `Send` nor `Sync`; cross-thread work goes through an explicit
message or wakeup mechanism, not shared mutable state. Ring head and tail use
atomics with explicit orderings because the kernel is the other party, not
because user threads share them. Never hold a `RefCell` borrow across a call
into foreign code (wakers are called after the borrow ends).

- **Worker threads are scoped** (`std::thread::scope`), spawned inside
  `Engine::scope`, and borrow engine-wide state instead of sharing it through
  `Arc`. Anything a worker touches lives outside the scope closure.
- **Jobs and results travel over `crossbeam-channel`.** The engine keeps the
  only job sender, so dropping the engine (also while unwinding) disconnects
  every worker and the scope can join.
- **Post, then notify.** A worker sends its result and only then triggers the
  primary driver's notifier; the engine resets the notifier before reading the
  result channel. Changing either order reintroduces a lost wakeup.
- **Nothing in the pool may block indefinitely.** Workers only get storage
  descriptors; a new pool operation must justify why it always terminates.

## 10. Verification

- **Every invariant gets a positive test and a negative control.** For type
  rules the control is a `compile_fail` doctest; for runtime rules it is a
  test that exercises the rejection path (full table, stale key, cancelled
  operation, error from the kernel).
- **Table changes are pinned.** Tests list the operations with no route for
  each realistic active set, so stranding one fails loudly.
- **Test boundaries:** empty, full, zero capacity, wrap-around, stale
  generation, completion before first poll, drop while in flight.
- **Be truthful in reports.** State what was run, on which target, and what
  was not (Miri, other operating systems). Estimates in
  `docs/architecture.md` (coverage percentages, performance claims) are
  quoted as estimates until measured here.
- **Measure before optimising.** Batching, registered buffers and `SQPOLL`
  are hypotheses about this workload until benchmarked; keep the simple,
  sound path as the baseline.

## 11. Style

- `rustfmt` defaults plus `rustfmt.toml`; no manual formatting.
- Public items are documented (`missing_docs` warns); docs state contracts
  (ownership, errors, panics), not restatements of the signature.
- Dependencies are added only when used, with the narrowest feature set;
  check `cargo tree -d` for duplicates after adding one.
- Do not commit unless asked.
