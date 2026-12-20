//! Typed Linux packet and CAN socket addresses and CAN frame layouts.
//!
//! NetBSD exposes only the classic raw CAN protocol. Socket creation there
//! probes the running kernel; builds do not assume that CAN is configured.

use core::num::NonZeroI32;
#[cfg(target_os = "linux")]
use core::num::NonZeroU16;

use crate::error::{Error, ErrorKind};

/// A positive kernel network-interface index.
///
/// `None` in a [`PacketAddress`] or [`CanAddress`] selects any interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InterfaceIndex(NonZeroI32);

impl InterfaceIndex {
    /// Builds an interface index, or returns `None` for zero or a negative value.
    #[must_use]
    pub const fn new(index: i32) -> Option<Self> {
        match NonZeroI32::new(index) {
            Some(index) if index.get() > 0 => Some(Self(index)),
            _ => None,
        }
    }

    /// The positive index passed to the socket address.
    #[must_use]
    pub const fn get(self) -> i32 {
        self.0.get()
    }

    pub(crate) fn from_raw(index: i32) -> Result<Option<Self>, Error> {
        if index == 0 {
            return Ok(None);
        }
        Self::new(index).map(Some).ok_or_else(invalid)
    }
}

/// The protocol selected by an `AF_PACKET` socket.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PacketProtocol {
    /// No protocol filter is selected.
    Unspecified,
    /// Receive all Ethernet protocols (`ETH_P_ALL`).
    All,
    /// One protocol value, such as IPv4 (`0x0800`) or IPv6 (`0x86dd`).
    EtherType(NonZeroU16),
}

#[cfg(target_os = "linux")]
impl PacketProtocol {
    /// The host-order Ethernet protocol value.
    #[must_use]
    pub const fn value(self) -> u16 {
        match self {
            Self::Unspecified => 0,
            Self::All => 3,
            Self::EtherType(value) => value.get(),
        }
    }

    /// Protocol argument for `socket(2)`, in network byte order.
    pub(crate) const fn socket_raw(self) -> u32 {
        crate::num::u32_from_u16(self.value().to_be())
    }

    pub(crate) const fn from_raw(value: u16) -> Self {
        match value {
            0 => Self::Unspecified,
            3 => Self::All,
            _ => match NonZeroU16::new(value) {
                Some(value) => Self::EtherType(value),
                None => Self::Unspecified,
            },
        }
    }
}

/// An `AF_PACKET` address: an optional interface and protocol filter.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PacketAddress {
    interface: Option<InterfaceIndex>,
    protocol: PacketProtocol,
}

#[cfg(target_os = "linux")]
impl PacketAddress {
    /// Selects an interface and protocol. `None` selects all interfaces.
    #[must_use]
    pub const fn new(interface: Option<InterfaceIndex>, protocol: PacketProtocol) -> Self {
        Self { interface, protocol }
    }

    /// The selected interface, or `None` for all interfaces.
    #[must_use]
    pub const fn interface(self) -> Option<InterfaceIndex> {
        self.interface
    }

    /// The protocol filter.
    #[must_use]
    pub const fn protocol(self) -> PacketProtocol {
        self.protocol
    }

    pub(crate) fn from_sockaddr(
        interface: i32,
        protocol: u16,
        hardware_address_len: u8,
    ) -> Result<Self, Error> {
        if hardware_address_len > 8 {
            return Err(invalid());
        }
        Ok(Self::new(
            InterfaceIndex::from_raw(interface)?,
            PacketProtocol::from_raw(u16::from_be(protocol)),
        ))
    }
}

#[cfg(target_os = "linux")]
#[expect(unsafe_code, reason = "implements rustix's SocketAddrArg for Linux sockaddr_ll")]
// SAFETY: the callback receives an initialized sockaddr_ll with its exact ABI length.
unsafe impl rustix::net::addr::SocketAddrArg for PacketAddress {
    unsafe fn with_sockaddr<R>(
        &self,
        f: impl FnOnce(
            *const rustix::net::addr::SocketAddrOpaque,
            rustix::net::addr::SocketAddrLen,
        ) -> R,
    ) -> R {
        const _: () = assert!(size_of::<libc::sockaddr_ll>() == 20);
        let raw = libc::sockaddr_ll {
            sll_family: rustix::net::AddressFamily::PACKET.as_raw(),
            sll_protocol: self.protocol.value().to_be(),
            sll_ifindex: self.interface.map_or(0, InterfaceIndex::get),
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0; 8],
        };
        let ptr: *const libc::sockaddr_ll = &raw const raw;
        f(ptr.cast(), 20_u32)
    }
}

/// A CAN protocol (`CAN_RAW` on Linux and NetBSD; ISO-TP and J1939 on Linux).
#[cfg(any(target_os = "linux", target_os = "netbsd"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum CanProtocol {
    /// Raw CAN frames (`CAN_RAW`).
    Raw,
    /// ISO-TP transport (`CAN_ISOTP`), Linux only.
    #[cfg(target_os = "linux")]
    IsoTp,
    /// SAE J1939 transport (`CAN_J1939`), Linux only.
    #[cfg(target_os = "linux")]
    J1939,
}

#[cfg(any(target_os = "linux", target_os = "netbsd"))]
impl CanProtocol {
    /// Protocol argument passed to `socket(AF_CAN, ...)`.
    #[must_use]
    pub const fn as_raw(self) -> u32 {
        match self {
            Self::Raw => 1,
            #[cfg(target_os = "linux")]
            Self::IsoTp => 6,
            #[cfg(target_os = "linux")]
            Self::J1939 => 7,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) const fn from_raw(value: u32) -> Option<Self> {
        match value {
            1 => Some(Self::Raw),
            6 => Some(Self::IsoTp),
            7 => Some(Self::J1939),
            _ => None,
        }
    }
}

/// A validated standard or extended CAN identifier.
#[cfg(any(target_os = "linux", target_os = "netbsd"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanId(CanIdKind);

#[cfg(any(target_os = "linux", target_os = "netbsd"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum CanIdKind {
    Standard(u16),
    Extended(u32),
}

#[cfg(any(target_os = "linux", target_os = "netbsd"))]
impl CanId {
    /// Builds an 11-bit identifier, or returns `None` when it is out of range.
    #[must_use]
    pub const fn standard(id: u16) -> Option<Self> {
        if id <= 0x07ff { Some(Self(CanIdKind::Standard(id))) } else { None }
    }

    /// Builds a 29-bit identifier, or returns `None` when it is out of range.
    #[must_use]
    pub const fn extended(id: u32) -> Option<Self> {
        if id <= 0x1fff_ffff { Some(Self(CanIdKind::Extended(id))) } else { None }
    }

    /// The identifier and extended-frame flag in Linux/NetBSD `can_id` form.
    #[must_use]
    pub fn as_raw(self) -> u32 {
        match self.0 {
            CanIdKind::Standard(id) => u32::from(id),
            CanIdKind::Extended(id) => id | 0x8000_0000,
        }
    }

    fn from_raw(raw: u32) -> Option<Self> {
        if raw & 0x6000_0000 != 0 {
            return None;
        }
        if raw & 0x8000_0000 != 0 {
            Self::extended(raw & 0x1fff_ffff)
        } else {
            Self::standard(u16::try_from(raw).ok()?)
        }
    }
}

/// A validated J1939 parameter group number.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct J1939Pgn(u32);

#[cfg(target_os = "linux")]
impl J1939Pgn {
    /// No PGN filter (`J1939_NO_PGN`).
    pub const ANY: Self = Self(0x40000);

    /// Builds an 18-bit PGN, or returns `None` when it is out of range.
    #[must_use]
    pub const fn new(pgn: u32) -> Option<Self> {
        if pgn <= 0x3ffff { Some(Self(pgn)) } else { None }
    }

    /// The value passed to `sockaddr_can`.
    #[must_use]
    pub const fn as_raw(self) -> u32 {
        self.0
    }

    #[cfg(target_os = "linux")]
    const fn from_raw(pgn: u32) -> Option<Self> {
        if pgn == Self::ANY.0 { Some(Self::ANY) } else { Self::new(pgn) }
    }
}

/// A protocol-specific CAN address.
#[cfg(any(target_os = "linux", target_os = "netbsd"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CanAddress {
    /// Raw CAN frames on one interface, or all interfaces when absent.
    Raw {
        /// Interface index, or `None` for all interfaces.
        interface: Option<InterfaceIndex>,
    },
    /// ISO-TP receive and transmit identifiers on one interface.
    #[cfg(target_os = "linux")]
    IsoTp {
        /// Interface index, or `None` for any interface.
        interface: Option<InterfaceIndex>,
        /// Identifier the socket receives.
        rx_id: CanId,
        /// Identifier the socket transmits.
        tx_id: CanId,
    },
    /// J1939 name, PGN and address on one interface.
    #[cfg(target_os = "linux")]
    J1939 {
        /// Interface index, or `None` for any interface.
        interface: Option<InterfaceIndex>,
        /// J1939 NAME, or zero to leave it unspecified.
        name: u64,
        /// Parameter group filter.
        pgn: J1939Pgn,
        /// J1939 source or destination address.
        address: u8,
    },
}

#[cfg(any(target_os = "linux", target_os = "netbsd"))]
impl CanAddress {
    /// Selects raw CAN on one interface, or all interfaces when absent.
    #[must_use]
    pub const fn raw(interface: Option<InterfaceIndex>) -> Self {
        Self::Raw { interface }
    }

    /// Selects ISO-TP receive/transmit identifiers and interface.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub const fn iso_tp(interface: Option<InterfaceIndex>, rx_id: CanId, tx_id: CanId) -> Self {
        Self::IsoTp { interface, rx_id, tx_id }
    }

    /// Selects the J1939 NAME, PGN, address and interface.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub const fn j1939(
        interface: Option<InterfaceIndex>,
        name: u64,
        pgn: J1939Pgn,
        address: u8,
    ) -> Self {
        Self::J1939 { interface, name, pgn, address }
    }

    /// The socket protocol for this address.
    #[must_use]
    pub const fn protocol(self) -> CanProtocol {
        match self {
            Self::Raw { .. } => CanProtocol::Raw,
            #[cfg(target_os = "linux")]
            Self::IsoTp { .. } => CanProtocol::IsoTp,
            #[cfg(target_os = "linux")]
            Self::J1939 { .. } => CanProtocol::J1939,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn from_sockaddr(
        interface: i32,
        address: &[u8],
        protocol: CanProtocol,
    ) -> Result<Self, Error> {
        let interface = InterfaceIndex::from_raw(interface)?;
        match protocol {
            CanProtocol::Raw => Ok(Self::raw(interface)),
            CanProtocol::IsoTp => {
                let rx_id = u32::from_ne_bytes(
                    address.get(..4).and_then(|bytes| bytes.try_into().ok()).ok_or_else(invalid)?,
                );
                let tx_id = u32::from_ne_bytes(
                    address
                        .get(4..8)
                        .and_then(|bytes| bytes.try_into().ok())
                        .ok_or_else(invalid)?,
                );
                Ok(Self::iso_tp(
                    interface,
                    CanId::from_raw(rx_id).ok_or_else(invalid)?,
                    CanId::from_raw(tx_id).ok_or_else(invalid)?,
                ))
            }
            CanProtocol::J1939 => {
                let name = u64::from_ne_bytes(
                    address.get(..8).and_then(|bytes| bytes.try_into().ok()).ok_or_else(invalid)?,
                );
                let pgn = u32::from_ne_bytes(
                    address
                        .get(8..12)
                        .and_then(|bytes| bytes.try_into().ok())
                        .ok_or_else(invalid)?,
                );
                let node = *address.get(12).ok_or_else(invalid)?;
                Ok(Self::j1939(interface, name, J1939Pgn::from_raw(pgn).ok_or_else(invalid)?, node))
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn decode_sockaddr(bytes: &[u8], protocol: CanProtocol) -> Result<Self, Error> {
        let interface = bytes
            .get(4..8)
            .and_then(|bytes| bytes.try_into().ok())
            .map(i32::from_ne_bytes)
            .ok_or_else(invalid)?;
        // Linux reports the protocol-specific sockaddr_can length: 8 for
        // raw, 16 for ISO-TP and 24 for J1939.
        let end = match protocol {
            CanProtocol::Raw => 8,
            CanProtocol::IsoTp => 16,
            CanProtocol::J1939 => 24,
        };
        let address = bytes.get(8..end).ok_or_else(invalid)?;
        Self::from_sockaddr(interface, address, protocol)
    }

    #[cfg(target_os = "netbsd")]
    pub(crate) fn decode_sockaddr(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < 16 || bytes.first() != Some(&16) {
            return Err(invalid());
        }
        let interface = bytes
            .get(4..8)
            .and_then(|bytes| bytes.try_into().ok())
            .map(i32::from_ne_bytes)
            .ok_or_else(invalid)?;
        Ok(Self::raw(InterfaceIndex::from_raw(interface)?))
    }
}

#[cfg(target_os = "linux")]
#[repr(C, align(8))]
struct RawSockaddrCan {
    family: u16,
    padding: u16,
    interface: i32,
    address: [u8; 16],
}

#[cfg(target_os = "linux")]
const _: () = {
    assert!(size_of::<RawSockaddrCan>() == 24);
    assert!(core::mem::offset_of!(RawSockaddrCan, interface) == 4);
    assert!(core::mem::offset_of!(RawSockaddrCan, address) == 8);
};

#[cfg(target_os = "netbsd")]
#[repr(C, align(4))]
struct RawSockaddrCan {
    len: u8,
    family: u8,
    padding: [u8; 2],
    interface: i32,
    address: [u8; 8],
}

#[cfg(target_os = "netbsd")]
const _: () = {
    assert!(size_of::<RawSockaddrCan>() == 16);
    assert!(core::mem::offset_of!(RawSockaddrCan, interface) == 4);
    assert!(core::mem::offset_of!(RawSockaddrCan, address) == 8);
};

#[cfg(any(target_os = "linux", target_os = "netbsd"))]
#[expect(unsafe_code, reason = "implements rustix's SocketAddrArg for sockaddr_can")]
// SAFETY: the callback receives an initialized target sockaddr_can and its exact ABI length.
unsafe impl rustix::net::addr::SocketAddrArg for CanAddress {
    unsafe fn with_sockaddr<R>(
        &self,
        f: impl FnOnce(
            *const rustix::net::addr::SocketAddrOpaque,
            rustix::net::addr::SocketAddrLen,
        ) -> R,
    ) -> R {
        #[cfg(target_os = "linux")]
        let mut address = [0; 16];
        #[cfg(target_os = "netbsd")]
        let address = [0; 16];
        let interface = match *self {
            Self::Raw { interface } => interface,
            #[cfg(target_os = "linux")]
            Self::IsoTp { interface, rx_id, tx_id } => {
                address
                    .get_mut(..4)
                    .unwrap_or_default()
                    .copy_from_slice(&rx_id.as_raw().to_ne_bytes());
                address
                    .get_mut(4..8)
                    .unwrap_or_default()
                    .copy_from_slice(&tx_id.as_raw().to_ne_bytes());
                interface
            }
            #[cfg(target_os = "linux")]
            Self::J1939 { interface, name, pgn, address: node } => {
                address.get_mut(..8).unwrap_or_default().copy_from_slice(&name.to_ne_bytes());
                address
                    .get_mut(8..12)
                    .unwrap_or_default()
                    .copy_from_slice(&pgn.as_raw().to_ne_bytes());
                if let Some(slot) = address.get_mut(12) {
                    *slot = node;
                }
                interface
            }
        };
        let interface = interface.map_or(0, InterfaceIndex::get);
        #[cfg(target_os = "linux")]
        let raw =
            RawSockaddrCan { family: crate::num::can_family(), padding: 0, interface, address };
        #[cfg(target_os = "netbsd")]
        let raw = {
            let mut netbsd_address = [0; 8];
            if let Some(bytes) = address.get(..8) {
                netbsd_address.copy_from_slice(bytes);
            }
            RawSockaddrCan {
                len: 16,
                family: crate::num::can_family(),
                padding: [0; 2],
                interface,
                address: netbsd_address,
            }
        };
        let ptr: *const RawSockaddrCan = &raw const raw;
        #[cfg(target_os = "linux")]
        {
            f(ptr.cast(), 24_u32)
        }
        #[cfg(target_os = "netbsd")]
        {
            f(ptr.cast(), 16_u32)
        }
    }
}

/// The frame format of a raw CAN payload.
#[cfg(any(target_os = "linux", target_os = "netbsd"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CanFrameKind {
    /// Classical CAN (`struct can_frame`, 16 bytes).
    Classic,
    /// CAN FD (`struct canfd_frame`, 72 bytes), Linux only.
    #[cfg(target_os = "linux")]
    Fd,
}

/// CAN FD flags.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CanFdFlags(u8);

#[cfg(target_os = "linux")]
impl CanFdFlags {
    /// Bit-rate switching (`CANFD_BRS`).
    pub const BRS: Self = Self(0x01);
    /// Error-state indicator (`CANFD_ESI`).
    pub const ESI: Self = Self(0x02);
    /// Kernel frame-format marker (`CANFD_FDF`).
    pub const FDF: Self = Self(0x04);

    /// Builds flags, or returns `None` for unknown bits.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Option<Self> {
        if bits & !0x07 == 0 { Some(Self(bits)) } else { None }
    }

    /// The raw flag bits.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }
}

/// A validated classical or FD CAN data frame.
///
/// RTR and error frames are not represented; decoding rejects their ID flags.
#[cfg(any(target_os = "linux", target_os = "netbsd"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CanFrame<'a> {
    kind: CanFrameKind,
    id: CanId,
    #[cfg(target_os = "linux")]
    flags: CanFdFlags,
    data: &'a [u8],
    len: u8,
}

#[cfg(any(target_os = "linux", target_os = "netbsd"))]
impl<'a> CanFrame<'a> {
    /// Builds a classical CAN data frame with at most eight payload bytes.
    ///
    /// # Errors
    ///
    /// [`CanFrameError::InvalidLength`] if `data` is longer than eight bytes.
    pub fn classic(id: CanId, data: &'a [u8]) -> Result<Self, CanFrameError> {
        let len = u8::try_from(data.len()).map_err(|_| CanFrameError::InvalidLength)?;
        if len > 8 {
            return Err(CanFrameError::InvalidLength);
        }
        Ok(Self {
            kind: CanFrameKind::Classic,
            id,
            #[cfg(target_os = "linux")]
            flags: CanFdFlags::default(),
            data,
            len,
        })
    }

    /// Decodes a complete native CAN frame without assuming alignment.
    ///
    /// # Errors
    ///
    /// [`CanFrameError::Truncated`] for fewer than 16 bytes;
    /// [`CanFrameError::InvalidLength`] for an invalid frame size or payload
    /// length; [`CanFrameError::InvalidIdentifier`] for unsupported CAN ID
    /// flags or an out-of-range standard identifier; and, on Linux,
    /// [`CanFrameError::InvalidFlags`] for unknown FD flags.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, CanFrameError> {
        if bytes.len() == 16 {
            let id = CanId::from_raw(decode_u32(bytes.get(..4).ok_or(CanFrameError::Truncated)?)?)
                .ok_or(CanFrameError::InvalidIdentifier)?;
            let len = *bytes.get(4).ok_or(CanFrameError::Truncated)?;
            if len > 8 {
                return Err(CanFrameError::InvalidLength);
            }
            let data = bytes.get(8..8 + usize::from(len)).ok_or(CanFrameError::Truncated)?;
            return Self::classic(id, data);
        }
        #[cfg(target_os = "linux")]
        if bytes.len() == 72 {
            let id = CanId::from_raw(decode_u32(bytes.get(..4).ok_or(CanFrameError::Truncated)?)?)
                .ok_or(CanFrameError::InvalidIdentifier)?;
            let len = *bytes.get(4).ok_or(CanFrameError::Truncated)?;
            if len > 64 {
                return Err(CanFrameError::InvalidLength);
            }
            let flags = CanFdFlags::from_bits(*bytes.get(5).ok_or(CanFrameError::Truncated)?)
                .ok_or(CanFrameError::InvalidFlags)?;
            let data = bytes.get(8..8 + usize::from(len)).ok_or(CanFrameError::Truncated)?;
            return Self::fd(id, flags, data);
        }
        if bytes.len() < 16 {
            Err(CanFrameError::Truncated)
        } else {
            Err(CanFrameError::InvalidLength)
        }
    }

    /// Builds a CAN FD frame with at most 64 payload bytes.
    ///
    /// # Errors
    ///
    /// [`CanFrameError::InvalidLength`] if `data` is longer than 64 bytes.
    #[cfg(target_os = "linux")]
    pub fn fd(id: CanId, flags: CanFdFlags, data: &'a [u8]) -> Result<Self, CanFrameError> {
        let len = u8::try_from(data.len()).map_err(|_| CanFrameError::InvalidLength)?;
        if len > 64 {
            return Err(CanFrameError::InvalidLength);
        }
        Ok(Self { kind: CanFrameKind::Fd, id, flags, data, len })
    }

    /// The frame format.
    #[must_use]
    pub const fn kind(self) -> CanFrameKind {
        self.kind
    }

    /// The standard or extended CAN identifier.
    #[must_use]
    pub const fn id(self) -> CanId {
        self.id
    }

    /// CAN FD flags, empty for a classical frame.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub const fn flags(self) -> CanFdFlags {
        self.flags
    }

    /// Payload bytes.
    #[must_use]
    pub const fn data(self) -> &'a [u8] {
        self.data
    }

    /// Encodes the frame in the native CAN ABI layout.
    #[must_use]
    pub fn encode(self) -> EncodedCanFrame {
        let mut bytes = [0; 72];
        bytes.get_mut(..4).unwrap_or_default().copy_from_slice(&self.id.as_raw().to_ne_bytes());
        if let Some(len) = bytes.get_mut(4) {
            *len = self.len;
        }
        #[cfg(target_os = "linux")]
        if matches!(self.kind, CanFrameKind::Fd)
            && let Some(flags) = bytes.get_mut(5)
        {
            *flags = self.flags.bits();
        }
        let data_len = usize::from(self.len);
        if let Some(target) = bytes.get_mut(8..8 + data_len) {
            target.copy_from_slice(self.data);
        }
        EncodedCanFrame { bytes, kind: self.kind }
    }
}

/// An encoded CAN frame, ready to use as an I/O buffer.
#[cfg(any(target_os = "linux", target_os = "netbsd"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EncodedCanFrame {
    bytes: [u8; 72],
    kind: CanFrameKind,
}

#[cfg(any(target_os = "linux", target_os = "netbsd"))]
impl EncodedCanFrame {
    /// The complete native frame bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        let len = match self.kind {
            CanFrameKind::Classic => 16,
            #[cfg(target_os = "linux")]
            CanFrameKind::Fd => 72,
        };
        self.bytes.get(..len).unwrap_or_default()
    }
}

/// Errors while validating a native CAN frame.
#[cfg(any(target_os = "linux", target_os = "netbsd"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CanFrameError {
    /// The frame is shorter than its fixed header.
    Truncated,
    /// The frame size or its payload length is outside the ABI limits.
    InvalidLength,
    /// The identifier has an unsupported flag or identifier value.
    InvalidIdentifier,
    /// The CAN FD frame contains an unknown flag.
    InvalidFlags,
}

#[cfg(any(target_os = "linux", target_os = "netbsd"))]
impl From<CanFrameError> for Error {
    fn from(_: CanFrameError) -> Self {
        Self::new(ErrorKind::InvalidInput)
    }
}

#[cfg(any(target_os = "linux", target_os = "netbsd"))]
fn decode_u32(bytes: &[u8]) -> Result<u32, CanFrameError> {
    let bytes = bytes.first_chunk::<4>().ok_or(CanFrameError::Truncated)?;
    Ok(u32::from_ne_bytes(*bytes))
}

#[cfg(any(target_os = "linux", target_os = "netbsd"))]
const _: () = {
    assert!(size_of::<RawCanFrame>() == 16);
    assert!(core::mem::offset_of!(RawCanFrame, id) == 0);
    assert!(core::mem::offset_of!(RawCanFrame, len) == 4);
    assert!(core::mem::offset_of!(RawCanFrame, data) == 8);
};

#[cfg(any(target_os = "linux", target_os = "netbsd"))]
#[repr(C, align(8))]
struct RawCanFrame {
    id: u32,
    len: u8,
    padding: [u8; 3],
    data: [u8; 8],
}

#[cfg(target_os = "linux")]
const _: () = {
    assert!(size_of::<RawCanFdFrame>() == 72);
    assert!(core::mem::offset_of!(RawCanFdFrame, id) == 0);
    assert!(core::mem::offset_of!(RawCanFdFrame, len) == 4);
    assert!(core::mem::offset_of!(RawCanFdFrame, flags) == 5);
    assert!(core::mem::offset_of!(RawCanFdFrame, data) == 8);
};

#[cfg(target_os = "linux")]
#[repr(C, align(8))]
struct RawCanFdFrame {
    id: u32,
    len: u8,
    flags: u8,
    reserved: [u8; 2],
    data: [u8; 64],
}

const fn invalid() -> Error {
    Error::new(ErrorKind::InvalidInput)
}

#[cfg(test)]
#[path = "../../tests/unit/unix/net_packet_can.rs"]
mod tests;
