//! QUIC over the engine's UDP operations (planned adapter).
//!
//! Only the TLS glue exists so far: [`crypto`] implements the
//! `quinn_proto::crypto` traits over `rustls::quic`, with every primitive
//! from the operating system's crypto library. The adapter that drives a
//! `quinn_proto::Endpoint` through `SendMsg`, `RecvMsg` and `Timeout` is
//! planned in `docs/roadmap/protocol-dispatch.md`.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the QUIC adapter that uses this glue is planned")
)]

pub(crate) mod crypto;
#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
pub(crate) mod provider;
