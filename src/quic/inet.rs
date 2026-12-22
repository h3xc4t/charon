//! IP carriers with one fixed route.
use core::net::{IpAddr, SocketAddr};
use zerocopy::{FromBytes, Immutable, KnownLayout, Unaligned, byteorder::network_endian::U16};

use super::{Carrier, Local, LocalMode, PACKET_LIMIT};
use crate::error::{Error, ErrorKind};

impl Local<SocketAddr> {
    /// Bind two-byte framing to a connected TCP peer, including its IPv6 scope.
    /// Keep the same stream for the lifetime of the tunnel.
    ///
    /// # Errors
    /// Returns the intact carrier if the stream has no matching peer.
    #[expect(clippy::result_large_err, reason = "preserve a pending Initial on rejection")]
    pub fn tcp(
        carrier: Carrier<SocketAddr>,
        stream: &std::net::TcpStream,
    ) -> Result<Self, Carrier<SocketAddr>> {
        if stream.peer_addr().ok().as_ref() != Some(carrier.peer()) {
            return Err(carrier);
        }
        Self::new(carrier, LocalMode::Exclusive)
    }
}

/// A fixed pair of unicast addresses using experimental IP protocol 253.
/// Reserve that protocol for this tunnel on an isolated network. The caller
/// must supply complete network-order packets, including the IP header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RawIp {
    local: IpAddr,
    peer: IpAddr,
}

#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct V4 {
    version_len: u8,
    service: u8,
    len: U16,
    id: U16,
    fragment: U16,
    ttl: u8,
    protocol: u8,
    checksum: U16,
    source: [u8; 4],
    destination: [u8; 4],
}

#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct V6 {
    version_flow: [u8; 4],
    len: U16,
    protocol: u8,
    hops: u8,
    source: [u8; 16],
    destination: [u8; 16],
}

const fn invalid() -> Error {
    Error::new(ErrorKind::InvalidInput)
}

impl RawIp {
    /// Experimental protocol number for both directions (RFC 4727).
    pub const PROTOCOL: u8 = 253;

    /// Pin endpoints. IPv6 link-local addresses need a zone absent from the header.
    ///
    /// # Errors
    /// Rejects mixed families, identical endpoints, unspecified, multicast,
    /// broadcast, mapped IPv4 and unscoped link-local IPv6 addresses.
    pub fn new(local: IpAddr, peer: IpAddr) -> Result<Self, Error> {
        if local == peer || local.is_ipv4() != peer.is_ipv4() {
            return Err(invalid());
        }
        for address in [local, peer] {
            if address.is_unspecified()
                || address.is_multicast()
                || match address {
                    IpAddr::V4(ip) => ip.is_broadcast(),
                    IpAddr::V6(ip) => ip.is_unicast_link_local() || ip.to_ipv4_mapped().is_some(),
                }
            {
                return Err(invalid());
            }
        }
        Ok(Self { local, peer })
    }

    /// Check a complete incoming IP envelope before feeding its payload to a carrier.
    /// Check receive truncation separately. IPv4 header checksums must be valid.
    ///
    /// # Errors
    /// Rejects other routes or protocols, options, extensions, fragments,
    /// length mismatches and packets outside the carrier bounds.
    pub fn decode(self, packet: &[u8]) -> Result<&[u8], Error> {
        let payload = match (self.local, self.peer) {
            (IpAddr::V4(local), IpAddr::V4(peer)) => {
                let (h, data) = V4::ref_from_prefix(packet).map_err(|_| invalid())?;
                if h.version_len != 0x45
                    || h.protocol != Self::PROTOCOL
                    || h.fragment.get() & !0x4000 != 0
                    || h.source != peer.octets()
                    || h.destination != local.octets()
                    || usize::from(h.len.get()) != packet.len()
                {
                    return Err(invalid());
                }
                let header = packet.get(..size_of::<V4>()).ok_or_else(invalid)?;
                let (words, _) = header.as_chunks::<2>();
                let sum: u32 = words.iter().map(|word| u32::from(u16::from_be_bytes(*word))).sum();
                // Ten words fit in u32. A valid one's complement sum folds to all ones.
                if (sum & 0xffff).wrapping_add(sum >> 16) != 0xffff {
                    return Err(invalid());
                }
                data
            }
            (IpAddr::V6(local), IpAddr::V6(peer)) => {
                let (h, data) = V6::ref_from_prefix(packet).map_err(|_| invalid())?;
                if h.version_flow[0] >> 4 != 6
                    || h.protocol != Self::PROTOCOL
                    || h.source != peer.octets()
                    || h.destination != local.octets()
                    || usize::from(h.len.get()) != data.len()
                {
                    return Err(invalid());
                }
                data
            }
            _ => return Err(invalid()),
        };
        if !(1..=PACKET_LIMIT).contains(&payload.len()) {
            return Err(invalid());
        }
        Ok(payload)
    }

    /// Open a nonblocking Linux IPv4 socket with kernel-generated headers.
    /// Send only the payload. Receive the whole IPv4 packet for [`Self::decode`].
    ///
    /// # Errors
    /// IPv6 raw sockets strip the header. Returns Unsupported for those,
    /// or the OS error on privilege, bind or connect failure.
    #[cfg(target_os = "linux")]
    pub fn open_v4(self) -> Result<std::os::fd::OwnedFd, Error> {
        use rustix::net::{self, AddressFamily, Protocol, SocketFlags, SocketType};
        if !self.local.is_ipv4() {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        let protocol =
            core::num::NonZeroU32::new(u32::from(Self::PROTOCOL)).map(Protocol::from_raw);
        let socket = net::socket_with(
            AddressFamily::INET,
            SocketType::RAW,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            protocol,
        )?;
        net::bind(&socket, &SocketAddr::new(self.local, 0))?;
        net::connect(&socket, &SocketAddr::new(self.peer, 0))?;
        Ok(socket)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/portable/quic/inet.rs"]
mod tests;

#[cfg(kani)]
#[path = "../../tests/kani/portable/quic/inet.rs"]
mod proofs;
