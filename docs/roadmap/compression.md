# Compression and checksum operations (planned)

Charon exposes CPU-bound buffer transforms in `OpGraph` (`TransformKind::Compress`,
`TransformKind::Decompress`, and `TransformKind::Hash` in `src/graph.rs`),
alongside standalone `crypto` (`SyscallOpKind::Hash`, currently SHA-2) and
`MemCopy` operations routed across `Backend::Inline`, `Backend::CpuBound`,
and `Backend::BlockingPool`. Dedicated compression and non-cryptographic
checksum operation kinds, Cargo feature flags, codec/checksum implementations,
additional pure-Rust cryptographic hashes missing from OS crypto libraries,
bounds checks, and graph execution glue remain unimplemented.

## Implementation

- **Cargo features, codecs, and checksums:** Add additive, off-by-default
  `compression` and `checksum` Cargo features (with optional per-codec or
  bundle flags if needed to keep dependency trees minimal) covering four
  compression families—**Zstd**, **LZ4** (block and frame),
  **Deflate / Gzip / Zlib**, and **Brotli**—and four non-cryptographic
  checksum algorithms—**CRC32 (IEEE)**, **CRC32C (Castagnoli)**,
  **Adler-32**, and **xxHash64 / XXH3**. Select crates that satisfy
  `deny.toml` (permissive licenses, no duplicate versions, no unmaintained
  or yanked crates, MSRV 1.100), preferring pure-Rust implementations with
  Miri-safe software fallbacks where hardware CRC32/SIMD acceleration is
  runtime-dispatched; isolate any C/FFI boundary behind `AGENTS.md` §9
  ownership and `SAFETY` contracts.
- **Pure-Rust cryptographic hashes missing from OS crypto libraries:**
  Extend `charon::crypto::HashAlgorithm` and `SyscallOpKind::Hash` /
  `SyscallOp::Hash` under additive Cargo feature gating alongside `crypto`
  with select cryptographic hashes absent from OS libraries such as Apple
  CommonCrypto/CryptoKit and Windows CNG: **BLAKE3** (pure-Rust `blake3`,
  without C or assembly bindings), **BLAKE2b / BLAKE2s** (`blake2`), and
  **SHA-3** (`SHA3-256`, `SHA3-384`, `SHA3-512`) plus fixed/bounded-output
  **SHAKE128 / SHAKE256** (`sha3`). Use only audited native Rust crates
  (never custom cryptographic primitives, per `AGENTS.md` §12), vetted by
  `cargo deny check` and MSRV `1.100`, with `zeroize` where applicable,
  explicit output-length bounds for XOFs (SHAKE and BLAKE3 extendable
  output), and pure-Rust software fallbacks (`SOFT_CRYPTO` / portable
  paths) for Miri.
- **Operation kinds, API, and security boundary:** Add
  `SyscallOpKind::Compress`, `SyscallOpKind::Decompress`, and
  `SyscallOpKind::Checksum` in `src/op.rs`, and feature-gated `SyscallOp`
  variants. Compression variants accept engine-owned source and destination
  `IoBuf` buffers plus typed codec, compression level, framing, and
  safety-limit options, returning both buffers and the written byte count on
  terminal completion. `SyscallOp::Checksum` accepts an engine-owned `IoBuf`
  plus algorithm and optional seed or running state for chunked hashing,
  returning the buffer and typed checksum value on terminal completion. Keep
  non-cryptographic checksums strictly in `SyscallOpKind::Checksum` /
  `charon::checksum`, separate from cryptographic hashes in
  `charon::crypto` (`SyscallOpKind::Hash`). Add `charon::compression` and
  `charon::checksum` modules mirroring `src/crypto.rs`, validating feature/algorithm
  availability, level/window/XOF-length bounds, and buffer slices at
  `submit` before any side effects with ownership intact.
- **Routing, thresholds, parallelism, and `OpGraph` execution:** Route
  `Compress`, `Decompress`, and `Checksum` in `OP_BACKEND_TABLE`
  (`src/backend.rs`) and `src/coverage.rs` across `Backend::Inline`,
  `Backend::CpuBound`, and `Backend::BlockingPool`, matching `MemCopy` and
  `SyscallOpKind::Hash`; reuse `SyscallOpKind::Hash` routing for the new
  cryptographic hashes. Measure and set per-algorithm inline payload
  thresholds in `src/cpu.rs` (`INLINE_COMPRESS_MAX`,
  `INLINE_DECOMPRESS_MAX`, `INLINE_CHECKSUM_MAX`, and hash thresholds) so
  small inputs run inline and larger payloads offload to `Backend::CpuBound`
  (`rayon`, via scoped fork/join) or `Backend::BlockingPool`. For BLAKE3
  tree-hashing on `Backend::CpuBound`, verify scoped fork/join compliance
  (`AGENTS.md` §11, no unscoped `rayon::spawn`). Wire execution for
  `TransformKind::Compress`, `TransformKind::Decompress`,
  `TransformKind::Checksum`, `TransformKind::Hash`, and
  `NodeOp::FusedCpuTransform` in `src/graph.rs` so multi-stage pipelines
  (such as read -> checksum/hash, compress -> checksum/hash, recv ->
  checksum -> decompress, and compress -> AEAD encrypt) run with
  transactional admission and intermediate buffer ownership. Evaluate
  chunked and streaming compression/checksum integration across `OpGraph`
  repeated stream subgraphs without borrowing caller stack frames past
  `submit`.
- **Resource limits, safety, and error semantics:** Enforce decompression-bomb
  mitigations: cap output by destination `IoBuf` capacity plus explicit
  expansion-ratio and window limits, and forbid unbounded internal decoder
  allocations. Route codec and XOF scratch/state allocations through
  fallible paths (`crate::fallible` / `try_reserve_exact`), returning
  `ErrorKind::OutOfMemory` on allocator refusal. Normalize corrupt streams,
  truncated frames, trailing garbage, invalid XOF lengths, and undersized
  destination buffers into `ErrorKind` without panicking, and never expose
  uninitialized destination bytes. Preserve cancellation, single terminal
  completion, and drain/join teardown guarantees.

## Verification

- Test all four compression families, all non-cryptographic checksum
  algorithms, and **BLAKE3**, **BLAKE2b / BLAKE2s**, **SHA-3**, and
  **SHAKE128 / SHAKE256** across empty, inline, and offloaded
  (`Backend::CpuBound` and `Backend::BlockingPool`) payload sizes, official
  known-answer vectors (BLAKE3 official vectors, RFC 7693 BLAKE2, NIST FIPS
  202 SHA-3/SHAKE, plus CRC/Adler/xxHash vectors), level and framing
  variants, seeded/chained checksum chunks, XOF output bounds,
  corrupt/truncated/trailing inputs, short output buffers, decompression-bomb
  limits, cancellation, capacity exhaustion, and teardown.
- Add `OpGraph` tests exercising `TransformKind::Compress`,
  `TransformKind::Decompress`, `TransformKind::Checksum`,
  `TransformKind::Hash`, and `NodeOp::FusedCpuTransform`, including
  mid-pipeline error propagation and buffer return.
- Add Kani proofs (with negative controls) covering pure configuration,
  seed/digest/XOF length/bounds validation, and routing table invariants.
- Run the full verification matrix from `AGENTS.md` (default,
  `--features compression`, `--features checksum`, `--features compression,checksum`,
  `--features compression,checksum,rayon`, `--features crypto`, and combined
  `compression,checksum,crypto,rayon`), including `cargo check-targets`,
  `cargo deny check`, MSRV `1.100`, `cargo doc --no-deps`, Miri (using
  `SOFT_CRYPTO` / pure-Rust software fallbacks where SIMD/CRC32 is
  runtime-dispatched), and inline-vs-offload threshold benchmarks.
