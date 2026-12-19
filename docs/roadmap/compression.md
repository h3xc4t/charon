# Compression, checksum, and buffer crypto operations (planned)

Charon exposes CPU-bound buffer transforms in `OpGraph` (`TransformKind::Compress`,
`TransformKind::Decompress`, and `TransformKind::Hash` in `src/graph.rs`),
alongside standalone `crypto` (`AeadEncrypt`/`AeadDecrypt` for AES-128/256-GCM
and ChaCha20-Poly1305, plus `SyscallOpKind::Hash` for SHA-2) and `MemCopy`
operations routed across `Backend::Inline`, `Backend::CpuBound`, and
`Backend::BlockingPool`. Dedicated compression and non-cryptographic checksum
operation kinds, Cargo feature flags, codec/checksum implementations,
additional pure-Rust cryptographic hashes, extended symmetric/asymmetric buffer
crypto operations, bounds checks, and graph execution glue remain unimplemented.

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
- **Symmetric and asymmetric buffer crypto (`charon::crypto`):** Complete
  common buffer crypto operations behind additive off-by-default Cargo
  feature(s) (umbrella and/or symmetric/asymmetric sub-features alongside
  `crypto`):
  - **Symmetric operations:** extend `AeadAlgorithm` with **XChaCha20-Poly1305**
    (192-bit nonce) and nonce-misuse-resistant **AES-GCM-SIV**; omit
    unauthenticated raw block/stream modes (ECB/CBC/CTR) from safe default
    APIs. Add **MAC** (**HMAC-SHA256/384/512**, **HMAC-SHA3**, keyed
    **BLAKE3** / **BLAKE2**) and **KDF** (**HKDF-SHA256/384/512**
    extract/expand and **BLAKE3** key derivation).
  - **Asymmetric operations:** add digital signatures (**Sign** /
    **Verify**: **Ed25519**, **ECDSA** `P-256` / `P-384`, **RSA-PSS**, and
    optional PKCS#1 v1.5 verification if needed), Diffie-Hellman key agreement
    (**KeyExchange**: **X25519**, **ECDH** `P-256` / `P-384`), one-shot
    public-key buffer encryption (**AsymmetricSeal** / **AsymmetricOpen**
    via **HPKE**, RFC 9180), and optional post-quantum **ML-KEM**
    (`ML-KEM-768` / hybrid X25519+ML-KEM-768).
  - **Key safety & crate rules:** source every primitive from audited
    native pure-Rust crates vetted by `cargo deny check` and MSRV `1.100`,
    use constant-time comparisons (`subtle`), `zeroize` secrets on drop
    and output buffers on any authentication or verification failure, keep
    `fmt::Debug` redacted, keep owned private keys non-`Copy` / non-`Clone`
    (`Arc`-shareable across `OpGraph` nodes), and run Miri under
    `SOFT_CRYPTO` fallbacks.
- **Operation kinds, API, and security boundary:** Add
  `SyscallOpKind::Compress`, `SyscallOpKind::Decompress`,
  `SyscallOpKind::Checksum`, `SyscallOpKind::Mac`, `SyscallOpKind::Kdf`,
  `SyscallOpKind::Sign`, `SyscallOpKind::Verify`,
  `SyscallOpKind::KeyExchange`, `SyscallOpKind::AsymmetricSeal`, and
  `SyscallOpKind::AsymmetricOpen` in `src/op.rs`, along with feature-gated
  `SyscallOp` variants over engine-owned `IoBuf` buffers. Keep
  non-cryptographic checksums strictly in `SyscallOpKind::Checksum` /
  `charon::checksum`, separate from cryptographic primitives in
  `charon::crypto`. Add `charon::compression` and `charon::checksum`
  modules mirroring `src/crypto.rs`, validating feature/algorithm
  availability, level/window/XOF-length/key/nonce/tag bounds, and buffer
  slices at `submit` before any side effects with ownership intact.
- **Routing, thresholds, parallelism, and `OpGraph` execution:** Route all
  new kinds in `OP_BACKEND_TABLE` (`src/backend.rs`) and `src/coverage.rs`
  across `Backend::Inline`, `Backend::CpuBound`, and
  `Backend::BlockingPool`, matching `MemCopy` and `crypto`. Measure and set
  per-algorithm inline thresholds in `src/cpu.rs` (`INLINE_COMPRESS_MAX`,
  `INLINE_DECOMPRESS_MAX`, `INLINE_CHECKSUM_MAX`, and symmetric/asymmetric
  crypto thresholds) so heavy asymmetric operations offload to
  `Backend::CpuBound` (`rayon`, via scoped fork/join) or
  `Backend::BlockingPool` and never stall the engine thread. For BLAKE3
  tree-hashing on `Backend::CpuBound`, verify scoped fork/join compliance
  (`AGENTS.md` §11, no unscoped `rayon::spawn`). Wire execution in
  `src/graph.rs` (`TransformKind::Compress`, `TransformKind::Decompress`,
  `TransformKind::Checksum`, `TransformKind::Hash`, `NodeOp::FusedCpuTransform`,
  and crypto nodes) for end-to-end pipelines (such as read -> compress ->
  sign/MAC/seal -> send/write and recv -> verify/open -> decompress ->
  write) with transactional admission, intermediate buffer ownership, and
  zeroization on mid-pipeline failure. Evaluate chunked/streaming
  integration with `OpGraph` repeated stream subgraphs without borrowing
  caller stack frames past `submit`.
- **Resource limits, safety, and error semantics:** Enforce decompression-bomb
  mitigations: cap output by destination `IoBuf` capacity plus explicit
  expansion-ratio and window limits, and forbid unbounded internal decoder
  allocations. Route codec, XOF, and crypto scratch/state allocations
  through fallible paths (`crate::fallible` / `try_reserve_exact`),
  returning `ErrorKind::OutOfMemory` on allocator refusal. Normalize corrupt
  streams, truncated frames, trailing garbage, invalid keys/signatures/tags/XOF
  lengths, and undersized destination buffers into `ErrorKind` without
  panicking, and never expose uninitialized or unauthenticated bytes.
  Preserve cancellation, single terminal completion, and drain/join
  teardown guarantees.

## Verification

- Test all four compression families, all non-cryptographic checksum
  algorithms, native cryptographic hashes (**BLAKE3**, **BLAKE2b / BLAKE2s**,
  **SHA-3**, **SHAKE128 / SHAKE256**), and all symmetric/asymmetric buffer
  crypto operations across empty, inline, and offloaded
  (`Backend::CpuBound` and `Backend::BlockingPool`) sizes.
- Add official KAT and Wycheproof test vectors (BLAKE3 official vectors,
  RFC 7693 BLAKE2, NIST FIPS 202 SHA-3/SHAKE, RFC 4231 HMAC, RFC 5869
  HKDF, RFC 8452 AES-GCM-SIV, RFC 8032 Ed25519, RFC 7748 X25519, RFC 9180
  HPKE, NIST ECDSA/RSA/ML-KEM, plus CRC/Adler/xxHash vectors), auth/verify
  failure zeroization checks, decompression-bomb caps, malformed/short-buffer
  errors, cancellation, exhaustion, and teardown tests.
- Add `OpGraph` tests exercising `TransformKind::Compress`,
  `TransformKind::Decompress`, `TransformKind::Checksum`,
  `TransformKind::Hash`, `NodeOp::FusedCpuTransform`, and asymmetric/MAC/KDF
  pipelines, including mid-pipeline error propagation and buffer zeroization.
- Add Kani proofs (with negative controls) covering pure configuration,
  key/nonce/tag/signature/XOF/seed length bounds, and routing table
  invariants.
- Run the full verification matrix from `AGENTS.md` (default,
  `--features compression`, `--features checksum`, `--features crypto`,
  `--features compression,checksum,crypto,rayon`, and any asymmetric/symmetric
  sub-features), including `cargo check-targets`, `cargo deny check`, MSRV
  `1.100`, `cargo doc --no-deps`, Miri (using `SOFT_CRYPTO` and pure-Rust
  software fallbacks), and inline-vs-offload threshold benchmarks.
