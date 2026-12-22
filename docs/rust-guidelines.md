# Rust guidelines

Charon targets edition 2024 and Rust 1.100. The crate’s [contributor instructions](../AGENTS.md) specify system-level exceptions, architecture rules and verification commands.

## 1. Enforcement

Enforce each invariant at the highest applicable level: types, const evaluation, lint, proof, unit test, debug assertion, runtime error. Check external input once at its boundary and return a validated type. Document why any weaker check is necessary.

Prefer the form that fails to compile over the one that fails at run time: `From` over `TryFrom`, `must_cast` over `cast`, a const assertion over a runtime check. Once a type or const assertion proves a bound, use the infallible form; never mask it with `unwrap_or(0)`, `unwrap_or_default()` or an ignored `if let`, which would hide a broken invariant as a silent wrong value.

## 2. Project baseline

### 2.1 Cargo.toml

The manifest defines the toolchain floor, dependency features, overflow checks, lint levels and build profiles. Keep warnings at zero. Build or lint all targets to instantiate generic const assertions.

### 2.2 clippy.toml

Keep arithmetic policy, casts, unsafe operations, panics, indexing, nesting and banned APIs visible to Clippy. Prefer restructuring. If a lint is wrong for one item, use a narrow `#[expect(lint, reason = "...")]`. Isolate allowances required by generated code. Test helpers can require explicit expectations even when Clippy allows a pattern directly in tests.

### 2.3 rustfmt.toml

Run stable rustfmt with the repository configuration. Keep nightly-only options out of stable configuration.

## 3. Types and state

Use distinct newtypes for identifiers, units, lengths and offsets. Encode nonzero values with `NonZero*` and closed choices with enums. Exhaustively match local enums. Seal traits when downstream implementations would invalidate assumptions.

Model protocols with typestate. A transition consumes its receiver and returns the new state. Recoverable failure returns the original value. Methods exist only on states with the required capability. Tokens that authorize one action have unique ownership. A typestate builder can require every mandatory field before construction. Use enum storage when runtime events select the next state.

Choose `PhantomData` for its variance, drop checking and auto traits. `fn() -> T` is covariant without owning T. `fn(T) -> T` gives an invariant brand. Introduce branded indices or zero-sized tokens when they capture a validity check. Cover forbidden transitions with diagnostic-specific compile-fail doctests.

## 4. Const evaluation

Assert static layout, bounds and table consistency beside their definitions. Constructors must reference const-generic assertions (`let () = Self::VALID;`) to force evaluation. Prefer `const fn` for pure calculations that can run at compile time. Derive table lengths and indices from their enum.

## 5. Failures

Use `Option` for one reason of absence and typed `Result` for distinguishable failures. Retain raw OS error codes when normalizing errors. Document public errors and effects. Validate before mutation and commit after the last fallible operation; `core::mem::DropGuard` can roll back a multi-step change that fails partway. Preserve inputs and cursors on transactional failure. Reserve panics for broken internal invariants or documented contracts that cannot report an error. Library code avoids `unwrap`, `expect`, `panic!`, `unreachable!` and runtime `assert!`; restructure so the type or a const assertion carries the invariant, or return the error.

## 6. Control flow

Use early returns, `?`, `let ... else`, let chains and match guards, including `if let` guards. Define per-platform items once with `cfg_select!` where paired `#[cfg]` attributes would repeat them. Prefer destructuring, checked slice APIs and exhaustive matches. Scope each mutable borrow to its use. Name independent operations when nesting obscures ownership or failure order.

## 7. Arithmetic

Use checked operations for external sizes and offsets, wrapping operations for modular counters, and saturation where the contract clamps. Use `From` to widen, `TryFrom` to narrow and `cast_signed` or `cast_unsigned` to reinterpret bits. Use standard bit operations and width-checked fields. State the overflow and rounding policy for fixed-point operations.

## 8. Allocation and ownership

Separate `core`, allocation and host interfaces where possible. Charon uses `std` for system resources and scoped threads. Give each allocation a size bound, owner and lifetime. Prefer fixed-capacity storage for constant bounds and preallocate runtime-bounded storage at setup. Make capacity exhaustion explicit and recoverable.

Allocate fallibly even where Clippy's ban list does not reach: `to_vec`, `to_owned`, `to_string`, `format!`, `collect` and `Vec::new` with `push` allocate infallibly. Use fixed-size storage, `crate::fallible` or `try_reserve_exact`.

Borrow instead of copying when the borrow costs no more. A copy wins when the borrow would add a runtime check, an allocation, or a lifetime that spreads through callers, and the value is at most 32 bytes and copied once. Do not copy only to change a type; reinterpret it under the conversion ranking in [wire formats](#11-wire-formats).

Use generation-tagged indices for reusable slots. Keep metadata outside the storage it describes. Arena reset invalidates every allocation together. Keep kernel-visible storage alive through terminal completion, including unwind and cancellation.

## 9. Data layout and dispatch

Use enum-indexed tables for decisions that differ only in data. Match exhaustively when behavior differs. For hot bulk operations, choose field layout from access patterns and measured costs. Derive generated tables from one definition and verify invariants against the generated result.

## 10. Concurrency

Prefer a single owner, scoped threads and bounded channels. Spawn threads fallibly with `thread::Builder::spawn_scoped` inside `std::thread::scope`; unscoped `thread::spawn` is banned, and `Builder::spawn` is reserved (with an explicit `#[expect]`) for process-lifetime pools joined on `Drop`. Borrow shared or mutable state (`&T`, `&mut T`) from the spawning thread whenever lifetimes allow, avoiding `Arc` clones and unnecessary ownership transfers. Prefer scoped fork/join parallelism (`rayon::in_place_scope` / `rayon::join`) over unscoped `rayon::spawn`. Document which atomic operation publishes data and which observes it. Use explicit ordering. Keep related state and decisions together under one lock when necessary. Avoid calling foreign code while holding a borrow or lock. Model synchronization with loom and check unsafe paths under Miri.

## 11. Wire formats

Validate byte availability, layout, representational validity and protocol semantics separately. Decode multi-byte fields with explicit endianness. Keep raw fields as integers until validated. Use compile-time layout assertions for ABI structures. Expose validated views with private fields. Bound framing and stuffing expansion before writing.

For typed byte conversions, prefer bytemuck for aligned data. When alignment is unknown, try `bytemuck::try_from_bytes` on the exact record first. Fall back to an owned `zerocopy::FromBytes::read_from_bytes` copy only for `TargetAlignmentGreaterAndInputNotAligned`. Reject other conversion errors. Validate protocol semantics separately.

Rank conversions: infallible by reference, then fallible by reference or infallible by value, then fallible by value. Prefer forms whose size and alignment the compiler checks (`must_cast`, `must_cast_ref`, `bytes_of`, `From`) over runtime checks. Choose the first rule that applies:

| Source and use | Conversion |
|---|---|
| Typed, aligned storage, such as a record to its bytes | `bytes_of` or `must_cast_ref` |
| The view escapes the statement, is mutated in place, or the record exceeds 32 bytes | `crate::abi::prefix`, keeping the `Cow` |
| A `[u8; N]` the code already has or needs, such as `as_chunks`, `split_first_chunk` or an exact-length `try_into` | `must_cast` by value |
| A slice prefix with a tail | `crate::abi::prefix`, keeping the `Cow` |

Never copy a record out of a fallible borrow (`prefix(..).map(|r| *r)`). The 32-byte bound limits copies; it is not a measured speed claim.

Protocol headers with fixed layouts, such as the QUIC segment header (`quic::records`) and the TLS record header (`crypto`), are `#[repr(C)]` zerocopy structs: `FromBytes`, `IntoBytes`, `Immutable`, `KnownLayout` and `Unaligned`, with multi-byte fields as `zerocopy::byteorder` types (`network_endian::U16`, `U32`). Alignment 1 makes every view infallible. Take the header with `first_chunk` or `split_first_chunk` and convert with `transmute_ref!` to read or `transmute!` to build; both are checked at compile time and work in `const fn`. Assert the struct size against the protocol constant. A single scalar, such as a 2-byte length prefix, stays `u16::from_be_bytes`. Packed bit fields use `bitbybit`. Variable-length or TLV records are bounded first, then decoded field by field. Native ABI mirrors keep the field types of their C headers (`sin_port: u16`, converted with `u16::from_be`), because `abi::prefix` needs `bytemuck::Pod`, which zerocopy's byte-order types do not implement.

These stay outside the conversion helpers:

| Site | Reason |
|---|---|
| Kernel-shared ring slots (`uring.rs`, `ioring.rs`, `pbuf.rs`) | Memory the kernel shares; read each published slot through a raw pointer after the index acquire, never through a Rust reference. |
| Typed kernel out-buffers (`iocp.rs`, `rio.rs`, signal records) | The kernel fills a typed Rust value; no byte view exists to convert. |
| `SocketAddrArg` encoders, `sock_filter` arrays | A stack record's address passes to one call; that is FFI lifetime, not decoding. |
| Buffer and CPU-operation slices | Views over engine-owned memory for the length of one call. |
| Sparse VM guest copies | The guest can change the memory concurrently, so it is copied raw. |

Use `bitflags::from_bits` for received flags unless the protocol specifies ignoring or forwarding unknown bits. Use width-checked bit fields for packed values.

## 12. Unsafe boundaries

Confine unsafe code to small reviewed modules. Document each unsafe function or trait’s caller obligations and each unsafe operation’s specific justification. Keep one operation per unsafe block. Account for unwinding, provenance, initialization, alignment, aliasing and destruction order. Audit `Send` and `Sync` separately.

Wrap FFI with safe ownership and lifetime contracts. Model MMIO access permissions and peripheral ownership in types. Volatile access alone provides no synchronization. Feature-gate hardware-specific instructions and verify runtime capabilities before use. Keep a portable path where the operation permits one.

## 13. Dependencies

Prefer existing language, library and repository facilities. Add a dependency for a specific gap and document it. Enable only required features. Keep optional integrations additive and disabled by default. Check duplicates with `cargo tree -d --target all` and apply repository license and advisory policy. `[lints.cargo]` denies unused dependencies. `.cargo/config.toml` sets a seven-day publish-age cooldown, so add or raise a requirement only to a version published at least seven days earlier.

## 14. Public APIs

Use standard conversion names: `as_` borrows cheaply, `to_` creates a value, `into_` consumes, `try_` reports failure. Prefer standard conversion traits and private fields. Keep generic wrappers thin. Expose the smallest visibility needed. Mark meaningful results `#[must_use]`. Document ownership, safety, errors and panic conditions. Changes to auto traits, derives, bounds, features and object safety can break downstream users.

## 15. Verification

Test positive behavior and a rejecting control. Cover zero, full, stale, wraparound and partial-failure boundaries. Assert state after rejection. Use compile-fail doctests for static restrictions, Kani for bounded arithmetic and bookkeeping, loom for interleavings and Miri for unsafe paths. Exercise actual OS behavior on named targets. Report exactly which checks ran. See [verification](verification.md).

## 16. Numerical contracts

Carry units and precision in types. Define tolerances, quantization, overflow and rounding at conversion boundaries. Make sample intervals and output limits explicit in control loops. Bound dynamic-programming storage and work. Avoid exposing secrets through logs, formatting or timing. Use vetted cryptographic implementations.

## 17. Numerical libraries

For deterministic fixed-point computations, select a `fixed` representation with documented range and fractional precision. Convert at interfaces. Use `ultraviolet` for floating-point geometry or SIMD where the workload warrants it. Both require the dependency justification above.

## 18. Traits

Derive every semantically valid trait. Use `Eq` and `Ord` only when their laws hold. Value types commonly support copying, comparison and hashing. Unique owners and authorization tokens require deliberate choices. Generic derives can add unnecessary parameter bounds. Give marker types their full valid trait set or implement the container trait explicitly. Lock public trait contracts with compile-time assertions. Gate ecosystem traits behind additive features.
