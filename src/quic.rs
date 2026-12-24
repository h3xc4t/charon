//! QUIC version 1 over registered UDP sockets or a caller-driven fixed peer.
//!
//! The application runs the endpoint on the engine thread and forwards
//! completions to it. Stream operations use the re-exported protocol types.

use alloc::sync::Arc;
use alloc::vec::Vec;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};

#[cfg(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    windows
))]
mod bluetooth;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "redox"))))]
mod bpf;
#[cfg(target_os = "linux")]
mod can;
mod crypto;
mod endpoint;
mod ethernet;
mod inet;
mod line;
mod local;
#[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "macos", windows))]
mod messages;
#[cfg(target_os = "macos")]
mod ndrv;
#[cfg(target_os = "linux")]
mod netlink;
#[cfg(target_os = "freebsd")]
mod netmap;
#[cfg(target_os = "linux")]
mod packet;
#[cfg(target_os = "linux")]
mod packet_rings;
#[cfg(target_os = "linux")]
mod radio;
#[cfg(all(target_os = "linux", target_pointer_width = "64", feature = "rdma"))]
mod rdma;
#[cfg(all(target_os = "linux", target_pointer_width = "64", feature = "rdma"))]
mod rdma_datagram;
mod records;
#[cfg(target_os = "linux")]
mod sctp;
mod shared;
#[cfg(target_os = "linux")]
mod tipc;
#[cfg(all(unix, not(target_os = "redox")))]
mod tunnel;
#[cfg(target_os = "linux")]
mod xdp;

#[cfg(all(unix, not(any(target_os = "linux", target_os = "redox"))))]
pub use bpf::Bpf;
#[cfg(target_os = "linux")]
pub use can::CanLink;
pub use crypto::HandshakeData;
pub use endpoint::{AddressValidation, Carrier, ConnectionId, Endpoint, PACKET_LIMIT, SendMode};
pub use ethernet::{EthernetFrame, EthernetLink};
pub use inet::{IpPacket, RawIp};
pub use line::{LineDecoder, LineFrame};
#[cfg(all(unix, not(target_os = "redox")))]
pub use local::recv_unix;
pub use local::{Local, LocalMode, LocalRead};
#[cfg(target_os = "macos")]
pub use messages::mach::{MachInbox, MachPorts};
#[cfg(windows)]
pub use messages::mailslot::Mailslots;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub use messages::posix::PosixQueues;
#[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "macos"))]
pub use messages::system_v::SystemVQueues;
#[cfg(target_os = "macos")]
pub use ndrv::Ndrv;
#[cfg(target_os = "linux")]
pub use netlink::Netlink;
#[cfg(target_os = "freebsd")]
pub use netmap::Netmap;
#[cfg(target_os = "linux")]
pub use packet::PacketSocket;
#[cfg(target_os = "linux")]
pub use packet_rings::PacketRings;
pub use quinn_proto::{ClientConfig, Connection, Event, ServerConfig, TransportConfig, VarInt};
#[cfg(target_os = "linux")]
pub use radio::RadioLink;
#[cfg(all(target_os = "linux", target_pointer_width = "64", feature = "rdma"))]
pub use rdma::RdmaLink;
#[cfg(all(target_os = "linux", target_pointer_width = "64", feature = "rdma"))]
pub use rdma_datagram::RdmaDatagramLink;
pub use records::{
    DecodedSegment, REASSEMBLER_RECORD_LIMIT, Reassembled, Reassembler, Records,
    SEGMENT_HEADER_LEN, SEGMENT_PAYLOAD_LIMIT, Segment,
};
#[cfg(target_os = "linux")]
pub use sctp::{Sctp, SctpPeer};
pub use shared::{SharedQueue, Wake};
#[cfg(target_os = "linux")]
pub use tipc::{TipcRead, recv_tipc, resolve_tipc};
#[cfg(all(unix, not(any(target_os = "macos", target_os = "redox"))))]
pub use tunnel::Tap;
#[cfg(all(unix, not(target_os = "redox")))]
pub use tunnel::Tunnel;
#[cfg(target_os = "linux")]
pub use xdp::Xdp;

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

/// One packet and the unconsumed channel bytes.
pub type DecodedFrame<'a> = (&'a [u8], &'a [u8]);

/// A length-prefixed QUIC packet for ordered byte channels such as pipes.
/// Keep the frame and a write offset until all bytes have been accepted.
/// A partial write followed by permanent failure requires closing the path.
#[derive(Debug)]
pub struct Frame {
    bytes: [u8; PACKET_LIMIT + 2],
    len: usize,
}

impl Frame {
    /// Copy an outbound packet, including its two-byte network-order length.
    ///
    /// # Errors
    /// Rejects empty packets and packets above the carrier limit.
    pub fn new(packet: &[u8]) -> Result<Self, crate::error::Error> {
        let invalid = || crate::error::Error::new(crate::error::ErrorKind::InvalidInput);
        let len = u16::try_from(packet.len()).map_err(|_| invalid())?;
        if len == 0 || packet.len() > PACKET_LIMIT {
            return Err(invalid());
        }
        let mut bytes = [0; PACKET_LIMIT + 2];
        let (header, payload) = bytes.split_at_mut(2);
        header.copy_from_slice(&len.to_be_bytes());
        payload.get_mut(..packet.len()).ok_or_else(invalid)?.copy_from_slice(packet);
        Ok(Self { bytes, len: packet.len().checked_add(2).ok_or_else(invalid)? })
    }

    /// The complete wire frame.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        self.bytes.split_at(self.len).0
    }

    /// Parse one packet and return the remaining stream bytes.
    /// On incomplete input retain all bytes and append the next read.
    /// EOF with buffered bytes means the channel truncated a packet.
    ///
    /// # Errors
    /// Close the path on an invalid length. Resynchronization is ambiguous.
    pub fn decode(input: &[u8]) -> Result<Option<DecodedFrame<'_>>, crate::error::Error> {
        let [a, b, body @ ..] = input else { return Ok(None) };
        let len = usize::from(u16::from_be_bytes([*a, *b]));
        if !(1..=PACKET_LIMIT).contains(&len) {
            return Err(crate::error::Error::new(crate::error::ErrorKind::InvalidInput));
        }
        Ok(body.split_at_checked(len))
    }
}
