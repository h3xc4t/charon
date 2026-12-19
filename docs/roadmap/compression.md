# Compression and checksum operations (planned)

Charon exposes CPU-bound buffer transforms in `OpGraph` (`TransformKind::Compress`,
`TransformKind::Decompress`, and `TransformKind::Hash` in `src/graph.rs`),
alongside standalone `crypto` (`SyscallOpKind::Hash`) and `MemCopy` operations
routed across `Backend::Inline`, `Backend::CpuBound`, and `Backend::BlockingPool`.
Dedicated compression and non-cryptographic checksum operation kinds, Cargo
feature flags, codec/checksum implementations, bounds checks, and graph
execution glue remain unimplemented.

## Implementation

- **Cargo features, codecs, and checksums:** Add additive, off-by-default
  `compression` and `checksum` Cargo features (with optional per-codec or
  bundle flags if needed to keep dependency trees minimal) covering four
  compression families—**Zstd**, **LZ4** (block and frame),
  **Deflate / Gzip / Zlib**, and **Brotli**—and four non-cryptographic
  checksum algorithms—**CRC32 (IEEE)**, **CRC32C (Castagnoli)**,
  **Adler-32**, and **xxHash64 / XXH3**. Keep non-cryptographic checksums
  explicitly separate from cryptographic digests in `charon::crypto`
  (`SyscallOpKind::Hash`). Select crates that satisfy `deny.toml` (permissive
  licenses, no duplicate versions, no unmaintained or yanked crates, MSRV
  1.100), preferring pure-Rust implementations with Miri-safe software
  fallbacks where hardware CRC32/SIMD acceleration is runtime-dispatched;
  isolate any C/FFI boundary behind `AGENTS.md` §9 ownership and `SAFETY`
  contracts.
- **Operation kinds and public API:** Add `SyscallOpKind::Compress`,
  `SyscallOpKind::Decompress`, and `SyscallOpKind::Checksum` in `src/op.rs`,
  and feature-gated `SyscallOp::Compress`, `SyscallOp::Decompress`, and
  `SyscallOp::Checksum` variants. Compression variants accept engine-owned
  source and destination `IoBuf` buffers plus typed codec, compression level,
  framing, and safety-limit options, returning both buffers and the written
  byte count on terminal completion. `SyscallOp::Checksum` accepts an
  engine-owned `IoBuf` plus algorithm and optional seed or running state for
  chunked hashing, returning the buffer and typed checksum value on terminal
  completion. Add `charon::compression` and `charon::checksum` modules
  mirroring `src/crypto.rs`, validating feature/algorithm availability,
  level/window bounds, and buffer slices at `submit` before any side effects
  with ownership intact.
- **Routing, thresholds, and `OpGraph` execution:** Route `Compress`,
  `Decompress`, and `Checksum` in `OP_BACKEND_TABLE` (`src/backend.rs`) and
  `src/coverage.rs` across `Backend::Inline`, `Backend::CpuBound`, and
  `Backend::BlockingPool`, matching `MemCopy` and `crypto`. Measure and set
  inline payload thresholds in `src/cpu.rs` (`INLINE_COMPRESS_MAX`,
  `INLINE_DECOMPRESS_MAX`, and `INLINE_CHECKSUM_MAX`) so small inputs run
  inline and larger payloads offload to `Backend::CpuBound` (`rayon`, via
  scoped fork/join) or `Backend::BlockingPool`. Wire execution for
  `TransformKind::Compress`, `TransformKind::Decompress`,
  `TransformKind::Checksum`, and `NodeOp::FusedCpuTransform` in
  `src/graph.rs` so multi-stage pipelines (such as read -> checksum,
  compress -> checksum, recv -> checksum -> decompress, and compress ->
  AEAD encrypt) run with transactional admission and intermediate buffer
  ownership. Evaluate chunked and streaming compression/checksum integration
  across `OpGraph` repeated stream subgraphs without borrowing caller stack
  frames past `submit`.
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

- Test all four compression families and all non-cryptographic checksum
  algorithms across empty, inline, and offloaded (`Backend::CpuBound` and
  `Backend::BlockingPool`) payload sizes, known-answer vectors, level and
  framing variants, seeded/chained checksum chunks, corrupt/truncated/trailing
  inputs, short output buffers, decompression-bomb limits, cancellation,
  capacity exhaustion, and teardown.
- Add `OpGraph` tests exercising `TransformKind::Compress`,
  `TransformKind::Decompress`, `TransformKind::Checksum`, and
  `NodeOp::FusedCpuTransform`, including mid-pipeline error propagation and
  buffer return.
- Add Kani proofs (with negative controls) covering pure configuration,
  seed/bounds validation, and routing table invariants.
- Run the full verification matrix from `AGENTS.md` (default,
  `--features compression`, `--features checksum`, `--features compression,checksum`,
  `--features compression,checksum,rayon`, and
  `--features compression,checksum,crypto,rayon`), including
  `cargo check-targets`, `cargo deny check`, MSRV `1.100`,
  `cargo doc --no-deps`, Miri (using software fallbacks where SIMD/CRC32 is
  runtime-dispatched), and inline-vs-offload threshold benchmarks.
