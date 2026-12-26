# Charon agent guide

Charon routes completion-based syscalls. Read [architecture](docs/architecture.md) before changing behaviour and update it with the change. Follow [Rust guidelines](docs/rust-guidelines.md) subject to §0. Use the relevant catalogue: [OS quirks and promises](docs/quirks.md), [typed options](docs/options.md), [socket families and handle passing](docs/sockets.md), [backend coverage](docs/coverage.md), [proofs](docs/verification.md), [release](docs/releasing.md), [GitHub workflow](docs/github-workflow.md), [agent setup](docs/agent-setup-handbook.md), [binding languages](docs/coding_guidelines/README.md). Source defines signatures and tables.

Prefer the language server (LSP) for code navigation, including definitions, references and symbol searches. When the LSP is unavailable or cannot answer the query, use `rg` for text or `rg --files` for paths. Skip `grep`.

## 0. Project overrides
Use std for OS resources and threads, core/alloc paths where available. Size Box/Vec/VecDeque at engine startup; heapless for constant bounds. Allocate fallibly wherever stable Rust allows, including `to_vec`, `to_owned`, `to_string`, `format!` and `collect`, which Clippy does not ban: buffers through `Heap::try_new` and `IoBuf::try_heap*`, `Box`/`Vec`/`VecDeque`/`String` through `crate::fallible` or `try_reserve_exact`; Clippy bans `Heap::new`, `Heap::zeroed`, `Box::new`, `Vec::with_capacity`, `VecDeque::with_capacity`, `vec!` (allowed in tests), `thread::spawn`, `thread::Builder::spawn` (unless explicitly `#[expect]`ed for a process-lifetime pool or test needing an unscoped `JoinHandle`), and `rayon::spawn`. `Rc::new`, `Arc::new` and foreign trait signatures returning `Box<dyn …>` have no stable fallible form; keep those few. No hash collections for operation state. Arc only for shared descriptor lifetime, remote state or task wakers; single-thread task drivers may use Rc/RefCell. Unwind through scoped teardown. Use the crate's normalized Error. Stable rustfmt, Clippy nesting threshold four, scoped test expectations with reasons.

## 1. Enforcement
Types > const assertions > lint > proof > unit test > debug assertion > runtime error. Justify weaker checks. Validate external data once at its boundary. Prefer conversions the compiler checks (`From`, `must_cast`, `bytes_of`). Never mask a proven bound with `unwrap_or`/defaults. Borrow rather than copy unless the borrow costs more ([enforcement](docs/rust-guidelines.md#1-enforcement), [allocation](docs/rust-guidelines.md#8-allocation-and-ownership)).

## 2. Typestate
Seal capability traits with a public supertrait in a private module. Transitions consume self and return ownership on rejection. Bind methods to valid states. Choose PhantomData variance deliberately; brand engine-local IDs invariantly. Mixed runtime state holds typed variants. Authority tokens are neither Copy nor Clone. Add error-coded compile_fail doctests for sealed traits and forbidden transitions.

## 3. Compile-time checks
Exhaustive matches for crate enums. Derive counts, indices and const tables from flat enums. Reference generic assertions from constructors. Prefer newtypes, NonZero, const fn and must_use. Use named modes for choices.

## 4. Failure
Normalize OS errors at completion, preserve raw codes. Reject before side effects with ownership intact. Accepted work yields exactly one terminal outcome including any partial loss. Validate before committing. Document errors, ownership and cancellation. Prefer the fallible form of every API (`try_*`, `get`, `checked_*`, `TryFrom`, `Builder::spawn_scoped`) and return the error; panic only for broken invariants in cold, justified helpers.

## 5. Control flow
Use early returns, let-else, chains and exhaustive match guards. Keep mutation local. Use stable APIs through the declared MSRV.

## 6. Arithmetic
Check external sizes, offsets and ranges. Wrap ring indices and generations; saturate only for deliberate clamping. Widen with From, narrow with TryFrom. Keep numeric casts in num.rs and enum discriminant helpers.

## 7. Routing
Dispatch by flat operation kind and backend mask in priority order. Activate only built, successfully probed drivers. Decline without side effects; capacity exhaustion is Busy and never spills. Mechanism-specific operations require that mechanism. Preserve Inline priority during fusion. Probe capabilities before dispatch; kTLS is per descriptor and direction.

## 8. Ownership and admission
Engine owns kernel-visible buffers, paths, handles and ancillary records until terminal completion. Retain descriptors across submit; register Windows pipes and sockets explicitly. Reserve operation slots, completion headroom and graph resources before submitting. Use slot + generation, keep allocator metadata outside managed memory. Allocate per-slot state at startup; justify per-operation allocation. Teardown drains and joins; leak if quiescence cannot be established. Inline handles only proven bounded, nonblocking work. Limits preserve state unless an explicit opt-in covers the effect.

## 9. Unsafe
Keep unsafe in existing ownership/FFI boundaries; justify new boundaries. One operation per block with a specific SAFETY comment. Document unsafe contracts and Send/Sync exclusions. Keep kernel pointers independent of Rust reference/Box uniqueness. Test kernel assumptions. Prefer rustix/windows-sys, then libc where typed calls cannot express the contract.

## 10. ABI and quirks
Decode kernel bytes as integers, validate flags and layouts, assert sizes against named headers. Read fixed native records through private Pod mirrors with size and offset assertions, ranked infallible by reference > fallible by reference ≥ infallible by value > fallible by value ([wire formats](docs/rust-guidelines.md#11-wire-formats)). Fixed protocol headers are `Unaligned` zerocopy structs with `network_endian` fields. Never read an unvalidated Rust enum from kernel memory. Probe availability by attempt. Document conflicting kernel behaviour, default, alternatives, affected promises and real-kernel tests in the quirks catalogue.

## 11. Concurrency
One engine per thread. Route remote work through messages/wakeups. Process-wide state lives in a caller-supplied ProcessControlBlock shared by all engines. Only context-free OS callbacks may use the documented static pointer. Test-only static mut lives inside individual tests with a once-per-test safety argument. Use portable_atomic except for kernel-shared atomics. Name publication partners and ordering. Prefer atomics/channels, model new lock-free protocols with loom and Miri. Workers post results before notifying; reset notifications before reading results. Spawn engine threads fallibly via `thread::Builder::spawn_scoped` inside `std::thread::scope`; only process-lifetime pools (`ProcessPool`, joined on `Drop`) may `#[expect]` `Builder::spawn`. Scoped threads borrow shared or mutable state (`&T`, `&mut T`) from the spawning thread whenever lifetimes allow instead of cloning `Arc`/handles or transferring ownership. Rayon work uses scoped fork/join (`rayon::in_place_scope` / `Scope::spawn` or `rayon::join`), never unscoped `rayon::spawn`. Bound worker work and lifetimes. Release RefCell borrows before waking. Engine owns the state machine; adapters never block in poll or own in-flight buffers.

## 12. Dependencies
Prefer core, std, existing crates. Justify each new dependency in Cargo.toml, minimize features, check duplicates with `cargo tree -d --target all`. Keep optional backends additive, off by default. Follow deny.toml and Clippy bans. Never implement cryptographic primitives here.

## 13. API and docs
Default to pub(crate). Derive semantically valid traits; preserve auto traits and downstream contracts. Document fallible and unsafe public functions, ownership and drop order. Keep generic shells thin.

Keep AGENTS.md terse and actionable. Keep docs/ readable as standalone references: use short prose for behavior and rationale, tables for comparisons, and exact symbols for search. State each rule once in its owning document and link to it elsewhere.

When behavior changes, replace superseded text in the same patch, including affected rustdoc and source comments. State the current contract, its scope and verified limits. Label planned work explicitly and remove the plan when shipped. Omit decision histories, ruling numbers, user prompts, and references to conversations, memory files or journals. Cite code, tests or primary platform sources when a claim needs evidence.

## 14. Lints
Cargo.toml and clippy.toml set policy. Keep warnings at zero. Prefer narrow expect with reason; allow only where generated code or a boundary requires it. Update policy alongside lint changes.

## 15. Verification
Test success, refusal, stale IDs, exhaustion, cancellation and teardown on each applicable primary. Pin table changes and transactional failures. Prove pure all-input invariants with Kani and a negative control. Measure optimization claims. Report native execution separately from cross-target checks. Put suites and harnesses under `tests/<type>/<platform>/` per [proofs and test layout](docs/verification.md#test-layout). Keep gated module declarations with their implementation.

## 16. Git
Follow [GitHub workflow](docs/github-workflow.md) for rulesets, stacks, merging, labels, milestones, projects and coordination. Major features branch from main as feature/<slug>; only feature/* accepts direct and force pushes. Sign every commit and check GitHub shows it verified. Open PRs as drafts in the one stack (hardware-blocked PRs in the hardware stack), assign yourself, and put deferred native work in #42, or in #161 if it needs hardware. Commit, push, mark ready and merge when requested, with a merge commit; GitHub deletes the merged branch. After a stacked merge, fetch, reset local branches to their restacked heads and re-sign them before the next merge.

## 17. Review
Check types, error effects, buffer lifetime, syscall contracts, capacity, feature gates, tests and affected catalogues.

## 18. Opt-ins
Default preserves P1–P10. Native keeps the contract; Planned awaits implementation; Absent lacks a mechanism; Refused requires an opt-in. Classify by worst applicable case: T4 proven unsound (unsafe + charon_unsound + proof/reproducer outside tests); T3 unverifiable claim (unsafe + charon_hazmat); T2 caller safety/state obligation (unsafe + proof); T1 named P2–P10 relaxation (Quirks + kernel tests for both settings). Record tier, promises, gate and verification in quirks and coverage. Distinguish planned gates from shipped APIs.

## Commands

Run all of these before calling a change done; every one must be clean.

```sh
cargo fmt --check
cargo clippy --all-targets          # zero warnings; also evaluates generic const asserts
cargo check-targets                 # clippy for every target in .cargo/config.toml; zero warnings
cargo test                          # unit, doc and compile_fail tests
cargo test --release                # optimiser- and overflow-check-dependent differences
cargo build --release
cargo doc --no-deps                 # zero warnings
cargo +nightly miri test --lib      # needs: rustup +nightly component add miri
cargo +nightly test --doc           # also checks compile_fail error codes (stable does not)
cargo kani --lib                    # proofs; needs: cargo install --locked kani-verifier && cargo kani setup
cargo --config "target.'cfg(all())'.rustflags=['--cfg=loom']" test --release --lib -- console::model crew::model secondary::model shared_queue::model   # loom models
cargo +1.100 check --all-targets     # the declared rust-version
cargo deny check                     # licences, advisories, bans; needs: cargo install --locked cargo-deny
cargo publish --dry-run              # what crates.io would receive
actionlint                           # after changing .github/workflows
```

With the `rayon`, `compression`, `checksum` and `crypto` features, run
`clippy --all-targets`, `check-targets`, `test --lib` (both profiles), `doc`,
nightly doctests, Miri and the MSRV check once more with `--features rayon`,
`--features compression`, `--features checksum`, `--features crypto`, and
`--features compression,checksum,crypto,rayon`; CI does. Miri with `rayon` runs under
`MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-permissive-provenance -Zmiri-ignore-leaks"`:
crossbeam-epoch 0.9.21, which rayon uses, breaks Stacked Borrows inside
its own list (`internal.rs:567`), not in charon's code; rayon's global
threads never exit, which `-Zmiri-ignore-leaks` allows. Miri with
`crypto` passes the `SOFT_CRYPTO` `--config` from the CI `miri` job:
RustCrypto picks SHA-2, SHA-3, AES and POLYVAL instructions at runtime on Apple
silicon, which Miri cannot run. ML-KEM 0.3.8 mandates AArch64 NEON; its
isolated round-trip test is ignored under AArch64 Miri and runs natively
and under x86_64 Miri.

With `rdma` run strict Clippy, docs and MSRV on Linux, and the ignored
`net::rdma` tests over `rdma_rxe` (see `tests/kernel/linux/rdma.rs`).

With `quic` run strict Clippy, both library profiles, docs and MSRV
on Linux, FreeBSD, macOS and Windows. AWS-LC needs a native C toolchain
(`clang-cl` on Windows ARM64). Check signatures, Retry and packet vectors.

Run native `test --lib --features tokio,async-io -- task_readiness_tests`
and the cross-target, docs and MSRV gates with all features when touching
executor adapters. Verify the Windows staged-packet cases and Unix pipe
wakeup in [executor readiness](docs/verification.md#executor-readiness).

With `--config "target.'cfg(all())'.rustflags=['--cfg=charon_hazmat']"`,
run `clippy --all-targets`, `check-targets` and
`test --lib -- raw_fcntl hazmat` once more: `charon::hazmat` (T3) is
compiled only with that cfg; CI does. Put the option after `clippy` or
`check-targets`: Cargo hands an earlier one to no external subcommand.

After changing `bindings/c`, `bindings/cpp`, or `SyscallOpKind`, run `cargo clippy --all-targets` and
`cargo test` in `bindings/c` ([C API](bindings/c/README.md)). The bindings are packages of their own,
which the commands above and CI do not reach. After changing another binding, run the commands of
its README. A change to `bindings/c/include/charon.h` affects those for
[Go](bindings/go/README.md), [Swift](bindings/swift/README.md), [Zig](bindings/zig/README.md),
[Java](bindings/java/README.md), [Kotlin](bindings/kotlin/README.md) and
[C#](bindings/csharp/README.md). A change to `bindings/c/src/host.rs` affects all, including
[Python](bindings/python/README.md), [Node](bindings/node/README.md) and
[Ruby](bindings/ruby/README.md).

CI (`.github/workflows/ci.yml`) runs every one of these on Linux except
`cargo kani`, whose proofs need more memory than a hosted runner has. It
runs on the development machine: a commit that
touches proven code names the Kani harnesses it ran (all, or which ones)
in its message. CI denies
warnings per command (`-- -D warnings`, `RUSTDOCFLAGS`), never through
`RUSTFLAGS`.

- `cargo check` alone is not enough: monomorphised const assertions are only
  evaluated by `build`, `clippy` and `test`.
- Engine and task tests issue real syscalls and are compiled out under Miri.
  Everything else must pass Miri.
- Shared engine and task tests run on each applicable Linux primary
  (io_uring, epoll, pool-only), macOS primary (kqueue, pool-only) and
  Windows primary (IOCP, pool-only).
- Kani proofs (`#[cfg(kani)] mod proofs`) are compiled only by
  `cargo kani`; clippy and the other commands never see them. See
  `docs/verification.md`.
- `check-targets` needs the targets installed (see `.cargo/config.toml`).
  CI runs only when dispatched (`gh workflow run ci.yml --ref <branch>`),
  with native Linux, macOS and Windows runners. Use the [native kernel checklist](docs/native-kernel-verification.md)
  for pre-merge and BSD, illumos and Solaris verification.
- A `RUSTFLAGS` environment variable replaces the flags in
  `.cargo/config.toml`; do not set it for routine builds. The CPU is left at
  the target baseline; set `-Ctarget-cpu` in your own cargo config.
