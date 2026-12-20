//! QUIC version 1 over the engine's registered UDP sockets.
//!
//! The application runs the endpoint on the engine thread and forwards
//! completions to it. Stream operations use the re-exported protocol types.

use alloc::sync::Arc;
use alloc::vec::Vec;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};

mod crypto;
mod endpoint;

pub use crypto::HandshakeData;
pub use endpoint::{AddressValidation, ConnectionId, Endpoint, SendMode};
pub use quinn_proto::{ClientConfig, Connection, Event, ServerConfig, TransportConfig, VarInt};

/// Configure a TLS 1.3 QUIC client using the OS trust store.
#[must_use = "the configuration is required to connect"]
///
/// # Errors
/// Returns an error if the trust store or QUIC TLS configuration is unavailable.
pub fn client_config(alpn: Vec<Vec<u8>>) -> Result<ClientConfig, rustls::Error> {
    let provider = Arc::new(crypto::tls_provider());
    let verifier = rustls_platform_verifier::Verifier::new(Arc::clone(&provider))?;
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    finish_client(tls, alpn)
}

/// Configure a client that trusts the supplied roots instead of the OS store.
///
/// # Errors
/// Returns an error if TLS 1.3 or QUIC packet protection is unavailable.
pub fn client_config_with_roots(
    alpn: Vec<Vec<u8>>,
    roots: rustls::RootCertStore,
) -> Result<ClientConfig, rustls::Error> {
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(crypto::tls_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    finish_client(tls, alpn)
}

fn finish_client(
    mut tls: rustls::ClientConfig,
    alpn: Vec<Vec<u8>>,
) -> Result<ClientConfig, rustls::Error> {
    tls.alpn_protocols = alpn;
    crypto::ClientConfig::new(Arc::new(tls))
        .map(|config| ClientConfig::new(Arc::new(config)))
        .ok_or_else(|| rustls::Error::General("QUIC client encryption unavailable".into()))
}

/// Configure a TLS 1.3 QUIC server and generate its address-token key.
///
/// # Errors
/// Returns an error if the key, certificate chain, provider or OS
/// random number generator is unavailable or rejects the configuration.
pub fn server_config(
    alpn: Vec<Vec<u8>>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ServerConfig, rustls::Error> {
    let provider = Arc::new(crypto::tls_provider());
    let mut secret = zeroize::Zeroizing::new([0; 32]);
    provider.secure_random.fill(&mut *secret).map_err(|_| rustls::Error::FailedToGetRandomBytes)?;
    let tokens = crypto::TokenKey::new(&provider, &secret).map_err(|err| {
        rustls::Error::General(alloc::format!("QUIC address token encryption: {err}"))
    })?;
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    tls.alpn_protocols = alpn;
    crypto::ServerConfig::new(Arc::new(tls))
        .map(|config| ServerConfig::new(Arc::new(config), Arc::new(tokens)))
        .ok_or_else(|| rustls::Error::General("QUIC server encryption unavailable".into()))
}

#[cfg(all(test, not(miri)))]
#[path = "../tests/unit/portable/quic/provider.rs"]
mod provider_tests;
