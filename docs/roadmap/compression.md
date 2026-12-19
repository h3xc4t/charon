# Compression operations (planned)

Charon exposes CPU-bound buffer transforms in `OpGraph` (`TransformKind::Compress`
and `TransformKind::Decompress` in `src/graph.rs`), alongside standalone
`crypto` and `MemCopy` operations routed across `Backend::Inline`,
`Backend::CpuBound`, and `Backend::BlockingPool`. Dedicated compression
operation kinds, Cargo feature flags, codecs, bounds checks, and graph
execution glue remain unimplemented.

## Implementation

- **Cargo features and codec selection:** Add an additive, off-by-default
  `compression` Cargo feature (with optional per-codec feature flags if
  needed to keep dependency trees minimal) covering four codec families:
  **Zstd**, **LZ4** (block and frame), **Deflate / Gzip / Zlib**, and
  **Brotli**. Select crates that satisfy `deny.toml` (permissive licenses,
  no duplicate versions, no unmaintained or yanked crates, MSRV 1.100),
  preferring Miri-compatible pure-Rust implementations; isolate any C/FFI
  codec boundary behind `AGENTS.md` §9 ownership and `SAFETY` contracts.
- **Operation kinds and public API:** Add `SyscallOpKind::Compress` and
  `SyscallOpKind::Decompress` in `src/op.rs`, and feature-gated `SyscallOp`
  variants accepting engine-owned source and destination `IoBuf` buffers
  plus typed codec, compression level, framing, and safety-limit options,
  returning both buffers and the written byte count on terminal completion.
  Add a `charon::compression` module mirroring `src/crypto.rs` with typed
  algorithm, level, framing, and config types, plus `ErrorKind` error
  normalization. Validate codec availability, level/window bounds, and
  buffer slices at `submit` before any side effects with ownership intact.
- **Routing, thresholds, and `OpGraph` execution:** Route `Compress` and
  `Decompress` in `OP_BACKEND_TABLE` (`src/backend.rs`) and
  `src/coverage.rs` across `Backend::Inline`, `Backend::CpuBound`, and
  `Backend::BlockingPool`, matching `MemCopy` and `crypto`. Measure and set
  inline payload thresholds in `src/cpu.rs` (`INLINE_COMPRESS_MAX` and
  `INLINE_DECOMPRESS_MAX`) so small inputs run inline and larger payloads
  offload to `Backend::CpuBound` (`rayon`, via scoped fork/join) or
  `Backend::BlockingPool`. Wire execution for `TransformKind::Compress`,
  `TransformKind::Decompress`, and `NodeOp::FusedCpuTransform` in
  `src/graph.rs` so multi-stage pipelines (such as read -> compress ->
  send/write, recv -> decompress -> write, and compress -> AEAD encrypt) run
  with transactional admission and intermediate buffer ownership. Evaluate
  chunked and streaming compression across `OpGraph` repeated stream
  subgraphs without borrowing caller stack frames past `submit`.
- **Resource limits, safety, and error semantics:** Enforce decompression-bomb
  mitigations: cap output by destination `IoBuf` capacity plus explicit
  expansion-ratio and window limits, and forbid unbounded internal decoder
  allocations. Route codec scratch and state allocations through fallible
  paths (`crate::fallible` / `try_reserve_exact`), returning
  `ErrorKind::OutOfMemory` on allocator refusal. Normalize corrupt streams,
  truncated frames, trailing garbage, and undersized destination buffers into
  `ErrorKind` without panicking, and never expose uninitialized destination
  bytes. Preserve cancellation, single terminal completion, and drain/join
  teardown guarantees.

## Verification

- Test all four codec families across empty, inline, and offloaded
  (`Backend::CpuBound` and `Backend::BlockingPool`) payload sizes, level and
  framing variants, corrupt/truncated/trailing inputs, short output buffers,
  decompression-bomb limits, cancellation, capacity exhaustion, and
  teardown.
- Add `OpGraph` tests exercising `TransformKind::Compress`,
  `TransformKind::Decompress`, and `NodeOp::FusedCpuTransform`, including
  mid-pipeline error propagation and buffer return.
- Add Kani proofs (with negative controls) covering pure configuration and
  limit validation as well as routing table invariants.
- Run the full verification matrix from `AGENTS.md` (default,
  `--features compression`, `--features compression,rayon`, and
  `--features compression,crypto,rayon`), including `cargo check-targets`,
  `cargo deny check`, MSRV `1.100`, `cargo doc --no-deps`, Miri, and
  inline-vs-offload threshold benchmarks.
