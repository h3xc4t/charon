# Crypto operations and direction-specific kTLS

Charon provides an additive, feature-gated (`crypto`, off by default) software
AEAD and SHA-2 layer plus one graph-level TLS 1.3 record route that lowers
independently per descriptor and direction onto Linux and FreeBSD kernel TLS
(kTLS).

## Contracts

| Area | Contract |
|---|---|
| Feature & dependencies | Additive `crypto` feature pulling audited pure-Rust `aes-gcm` 0.11, `chacha20poly1305` 0.11, `sha2` 0.11 and `zeroize` 1.9 (`default-features = false`, zero `unsafe` in `src/crypto.rs`, zero duplicate crate versions in `cargo tree -d --target all --all-features`). |
| Key ownership | `AeadKey` and `TlsTrafficKey` own secret bytes by value, are neither `Copy` nor `Clone` (enforced by compile-fail doctest `tests/doctest/compile-fail/portable/crypto/key_not_clone.md`), redact `Debug`, wipe with `zeroize` on drop, and share across operations via `Arc`. |
| Record & nonce limits | TLS 1.3 RFC 8446 §5.1–§5.5 framing (`TLS_MAX_PLAINTEXT_LEN = 16 384`, `TLS_MAX_CIPHERTEXT_LEN = 16 640`, `TLS_RECORD_OVERHEAD = 22`). Default per-key record limits are `2^23` for AES-GCM (`TLS_AES_GCM_RECORD_LIMIT`) and `u64::MAX - 1` for ChaCha20-Poly1305 (`TLS_CHACHA20_RECORD_LIMIT`); exhaustion fails with `ErrorKind::LimitReached` before mutating buffers or sequence state. |
| Standalone operations | `SyscallOp::AeadSeal`, `SyscallOp::AeadOpen` (`Aes128Gcm`, `Aes256Gcm`, `ChaCha20Poly1305`) and `SyscallOp::Hash` (`Sha256`, `Sha384`, `Sha512`) returning `Done::Aead` and `Done::Hash`. |
| Buffering on auth failure | Unauthenticated plaintext is never exposed. `aead_open` wipes `dst` with `zeroize` on tag failure; `TlsRecordCipher::open_record` / `open_record_from_scratch` decrypt into a private scratch buffer, copy to caller output only after tag verification and content-type decoding succeed, wipe scratch unconditionally, leave sequence unchanged, and report `ErrorKind::InvalidData` with `FailureEffect::NoEffect`. kTLS RX failures (`EBADMSG` -> `InvalidData`) wipe the output buffer before returning `len == 0`. |
| Direction-specific kTLS | `KernelTls::{Off, Tx, Rx, TxRx}` tracked per registered descriptor (`Engine::descriptor_tls`, `Engine::enable_ktls`). Both TX and RX paths support kTLS independently: `OpBuilder::tls_encrypt_buf` / `tls_encrypt_handoff` -> `send_sequential` fuses into `FusedTlsSend` (`TLS_SET_RECORD_TYPE`) when TX kTLS is active; `recv_sequential` -> `OpBuilder::tls_decrypt` fuses into `FusedTlsRecv` (`TLS_GET_RECORD_TYPE` on Linux, `struct tls_get_record` on FreeBSD) when RX kTLS is active. Either direction falls back independently to software AEAD with identical ticket ownership and outcomes. TX zero-copy/splice optimizations stay TX-only (RX kTLS sockets never enter RX `Splice`). |
| Zero-copy receive (`RecvZeroCopy`) | `RecvZeroCopyMode` models modern kernel RX zero-copy mechanisms (`IoUringIfq` for Linux `IORING_OP_RECV_ZC`/`IORING_REGISTER_ZCRX_IFQ`, `DevmemTcp` for `MSG_SOCK_DEVMEM`, `TcpMmap` for `TCP_ZEROCOPY_RECEIVE`, `WinRio` for `RIOReceive`), exposed via `SyscallOp::RecvZeroCopy`. Every mode is refused intact with `ErrorKind::Unsupported` (`Engine::supports(SyscallOpKind::RecvZeroCopy) == false`) unless an active driver implements a verified kernel primitive. |

## Measured `CpuBound` dispatch thresholds

Measured on Linux 7.3.5 x86_64 (baseline target CPU, `--release --features crypto,rayon`,
batch of 16 operations averaged over 64 rounds via
`cargo test --release --lib --features crypto,rayon -- --ignored --nocapture measure_crypto_dispatch_thresholds`):

| Workload | Payload | Direct 1T (us/batch) | `Inline` (us/batch) | `CpuBound` (us/batch) | `BlockingPool` (us/batch) |
|---|---:|---:|---:|---:|---:|
| `aes128-gcm` | 64 B | 3.7 | 10.7 | declined | 20.6 |
| `aes128-gcm` | 1 KiB | 9.5 | 18.6 | declined | 22.4 |
| `aes128-gcm` | 2 KiB | 15.2 | declined | 42.3 | 28.3 |
| `aes128-gcm` | 4 KiB | 27.4 | declined | 50.7 | 35.7 |
| `aes128-gcm` | 8 KiB | 51.0 | declined | 60.8 | 47.7 |
| `aes256-gcm` | 4 KiB | 33.2 | declined | 51.8 | 34.7 |
| `aes256-gcm` | 8 KiB | 63.2 | declined | 61.0 | 45.5 |
| `chacha20-poly1305` | 4 KiB | 55.4 | declined | 62.3 | 34.1 |
| `chacha20-poly1305` | 8 KiB | 102.7 | declined | 74.5 | 45.8 |
| `sha256` | 256 B | 17.8 | 22.1 | declined | 11.7 |
| `sha256` | 1 KiB | 55.1 | 60.2 | declined | 25.1 |
| `sha256` | 2 KiB | 104.7 | declined | 46.7 | 42.9 |
| `sha256` | 4 KiB | 207.0 | declined | 66.2 | 71.9 |
| `sha256` | 16 KiB | 776.2 | declined | 155.4 | 231.6 |
| `sha256` | 64 KiB | 2998.5 | declined | 677.5 | 931.0 |

Based on these measurements, dispatch splits into two thresholds in `src/cpu.rs`
(`CryptoRequest::fits_inline`):

- `INLINE_AEAD_MAX = 4096` bytes (4 KiB): AEAD and TLS 1.3 records up to 4 KiB
  stay `Inline` (~0.2–3.5 us/op); larger records (8–16 KiB+) offload to
  `CpuBound` or `BlockingPool` where worker parallelism overtakes dispatch cost.
- `INLINE_HASH_MAX = 1024` bytes (1 KiB): software SHA-2 crosses over much
  earlier (~2.2x–5.0x speedup on `CpuBound` from 2 KiB to 64 KiB).

## Verification

### Native Linux execution

Executed natively on Linux 7.3.5 x86_64 (`io_uring`, `epoll`, `BlockingPool`,
`Inline`, and `CpuBound` with `rayon`):

- **Reference vectors (`tests/unit/portable/crypto.rs`):** NIST FIPS 180-4
  SHA-256/384/512, NIST SP 800-38D AES-128-GCM and AES-256-GCM, RFC 8439 §2.8.2
  ChaCha20-Poly1305, RFC 8448 §3 TLS 1.3 Client Finished (seq 0) and Server
  Application Data (seq 1), auth-failure wiping, sequence/record limit refusal,
  and `Debug` redaction.
- **Graph planner & kTLS ABI (`tests/unit/portable/graph.rs`,
  `tests/unit/unix/sys/unix/tls.rs`):** independent TX-only, RX-only, TX+RX and
  Off lowering; Linux `TLS_SET_RECORD_TYPE` / `TLS_GET_RECORD_TYPE` cmsg layout
  and decoder bounds.
- **Engine & kernel tests (`tests/kernel/unix/engine/crypto_tls.rs`):**
  standalone AEAD/Hash across `Inline`, `CpuBound` and `BlockingPool`; graph
  TLS 1.3 record round-trip (caller buffer + file handoff across content types);
  authentication failure preserving RX sequence and cancelling dependents;
  truncated RX record (`InvalidInput`) and partial TX pipe write cancelling
  dependents; close/cancel ordering and record-limit exhaustion; `enable_ktls`
  `Busy` refusal while in flight; and software fallback when `HardwareCaps::KTLS`
  is absent.
- **Live Linux kTLS execution:** Executed natively on Linux 7.3.5 x86_64 with
  the `tls` kernel ULP loaded (`HardwareCaps::KTLS == true`) on both `io_uring`
  and `epoll` (`ktls_independent_directional_fallback_and_offload` and
  `ktls_all_ciphers_interop_and_rx_auth_failure`): independent TX-only, RX-only
  and `TxRx` installation via `Engine::enable_ktls` and `Engine::descriptor_tls`
  (4-byte `struct tls_crypto_info` probe), all three TLS 1.3 ciphers
  (`Aes128Gcm`, `Aes256Gcm`, `ChaCha20Poly1305`), `ApplicationData` and
  `Handshake` record-type cmsgs (`TLS_SET_RECORD_TYPE` / `TLS_GET_RECORD_TYPE`),
  wire interoperability between software `TlsRecordCipher` and kernel kTLS,
  same-socket reverse-direction software fallback, and kernel RX `EBADMSG`
  authentication failure normalized to `ErrorKind::InvalidData` with wiped
  output.
- **Kani proofs (`cargo kani --lib --features crypto`):** `crypto.rs` sequence,
  nonce injectivity, header round-trip and inner plaintext stripping proofs;
  `sys/unix/tls.rs` RX control decoder bounds/discriminant proof; and
  `graph.rs` independent TX and RX kTLS fusion proofs (each checked with a
  negative control; see [verification](../verification.md)).
- **Miri & doctests:** portable crypto, graph and TLS framing units under
  `cargo +nightly miri test --lib --features crypto` (and `crypto,rayon`), plus
  `cargo +nightly test --doc --features crypto` verifying the `AeadKey`
  non-`Clone` compile-fail doctest.

### Cross-target checks

- `cargo check-targets` (Clippy `-D warnings`) checked across Linux, FreeBSD,
  macOS and Windows with default features, `--features rayon`, `--features crypto`,
  `--features crypto,rayon`, and `--cfg=charon_hazmat`. FreeBSD kTLS socket
  options (`TCP_TXTLS_ENABLE`, `TCP_RXTLS_ENABLE`, `TCP_TXTLS_MODE`,
  `TCP_RXTLS_MODE`, `TLS_GET_RECORD`, `struct tls_enable`, `struct tls_get_record`)
  are checked against FreeBSD 15.1 headers and cross-compiled, pending a native
  FreeBSD run.

[Architecture](../architecture.md) · [Coverage](../coverage.md) · [Quirks](../quirks.md) · [Verification](../verification.md)
