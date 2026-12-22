//! Typed RFCOMM and L2CAP socket addresses.

use core::num::{NonZeroU8, NonZeroU16};

#[cfg(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    test
))]
use crate::error::{Error, ErrorKind};

/// A Bluetooth address in display order, most-significant octet first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BluetoothDeviceAddress([u8; 6]);

impl BluetoothDeviceAddress {
    /// The wildcard local radio address.
    pub const ANY: Self = Self([0; 6]);

    /// Builds an address from its six display-order octets.
    #[must_use]
    pub const fn new(octets: [u8; 6]) -> Self {
        Self(octets)
    }

    /// The six display-order octets.
    #[must_use]
    pub const fn octets(self) -> [u8; 6] {
        self.0
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        test
    ))]
    pub(crate) const fn to_native(self) -> [u8; 6] {
        let mut octets = self.0;
        octets.reverse();
        octets
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        test
    ))]
    const fn from_native(mut octets: [u8; 6]) -> Self {
        octets.reverse();
        Self(octets)
    }
}

/// A Bluetooth transport selected for a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BluetoothProtocol {
    /// RFCOMM byte streams.
    Rfcomm,
    /// L2CAP sequenced packets.
    L2cap,
}

/// An RFCOMM channel or an L2CAP PSM/CID address.
///
/// The variants cannot be constructed outside this crate; use the validated
/// constructors.
///
/// ```compile_fail,E0639
/// use charon::net::{BluetoothAddress, BluetoothDeviceAddress};
///
/// let _ = BluetoothAddress::Rfcomm {
///     device: BluetoothDeviceAddress::ANY,
///     channel: None,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BluetoothAddress {
    /// RFCOMM device and channel. `None` selects an automatic local channel.
    #[non_exhaustive]
    Rfcomm {
        /// Local or remote device address.
        device: BluetoothDeviceAddress,
        /// Channel 1–30, or `None` for an automatically assigned local channel.
        channel: Option<NonZeroU8>,
    },
    /// L2CAP device and protocol/service multiplexer.
    #[non_exhaustive]
    L2cap {
        /// Local or remote device address.
        device: BluetoothDeviceAddress,
        /// A valid PSM, or `None` for automatic local assignment.
        psm: Option<NonZeroU16>,
        /// Connection identifier reported by the system, when available.
        cid: Option<NonZeroU16>,
    },
}

impl BluetoothAddress {
    /// Builds an RFCOMM address. Channel zero requests automatic assignment
    /// when binding; channels 1–30 select an explicit channel.
    #[must_use]
    pub const fn rfcomm(device: BluetoothDeviceAddress, channel: u8) -> Option<Self> {
        if channel > 30 {
            return None;
        }
        Some(Self::Rfcomm { device, channel: NonZeroU8::new(channel) })
    }

    /// Builds an L2CAP address. PSM zero requests automatic assignment
    /// when binding; other values must have bit 0 set and bit 8 clear.
    #[must_use]
    pub const fn l2cap(device: BluetoothDeviceAddress, psm: u16) -> Option<Self> {
        if !Self::valid_psm(psm) {
            return None;
        }
        Some(Self::L2cap { device, psm: NonZeroU16::new(psm), cid: None })
    }

    const fn valid_psm(psm: u16) -> bool {
        psm == 0 || psm & 0x0101 == 1
    }

    /// The transport this address uses.
    #[must_use]
    pub const fn protocol(self) -> BluetoothProtocol {
        match self {
            Self::Rfcomm { .. } => BluetoothProtocol::Rfcomm,
            Self::L2cap { .. } => BluetoothProtocol::L2cap,
        }
    }

    /// The device address.
    #[must_use]
    pub const fn device(self) -> BluetoothDeviceAddress {
        match self {
            Self::Rfcomm { device, .. } | Self::L2cap { device, .. } => device,
        }
    }

    /// The RFCOMM channel, or `None` for a wildcard/automatic channel.
    #[must_use]
    pub const fn channel(self) -> Option<NonZeroU8> {
        match self {
            Self::Rfcomm { channel, .. } => channel,
            Self::L2cap { .. } => None,
        }
    }

    /// The L2CAP PSM, or `None` for a wildcard/automatic PSM.
    #[must_use]
    pub const fn psm(self) -> Option<NonZeroU16> {
        match self {
            Self::L2cap { psm, .. } => psm,
            Self::Rfcomm { .. } => None,
        }
    }

    /// The L2CAP connection identifier, when reported by the system.
    #[must_use]
    pub const fn cid(self) -> Option<NonZeroU16> {
        match self {
            Self::L2cap { cid, .. } => cid,
            Self::Rfcomm { .. } => None,
        }
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        windows
    ))]
    pub(crate) const fn is_connectable(self) -> bool {
        match self {
            Self::Rfcomm { device, channel } => !device.is_any() && channel.is_some(),
            Self::L2cap { device, psm, .. } => !device.is_any() && psm.is_some(),
        }
    }

    /// Whether this address selects the endpoint a socket reports as
    /// `name`. A channel or PSM must be set. An address without a CID
    /// accepts any.
    #[cfg(any(
        test,
        kani,
        all(
            feature = "quic",
            any(
                target_os = "linux",
                target_os = "freebsd",
                target_os = "netbsd",
                target_os = "dragonfly",
                windows
            )
        )
    ))]
    pub(crate) fn is_named_by(self, name: Self) -> bool {
        self.device() == name.device()
            && match (self, name) {
                (Self::Rfcomm { channel, .. }, Self::Rfcomm { channel: named, .. }) => {
                    channel.is_some() && channel == named
                }
                (Self::L2cap { psm, cid, .. }, Self::L2cap { psm: named, cid: actual, .. }) => {
                    psm.is_some() && psm == named && (cid.is_none() || cid == actual)
                }
                (Self::Rfcomm { .. }, Self::L2cap { .. })
                | (Self::L2cap { .. }, Self::Rfcomm { .. }) => false,
            }
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        test
    ))]
    pub(crate) fn from_rfcomm_raw(device: [u8; 6], channel: u8) -> Result<Self, Error> {
        Self::rfcomm(BluetoothDeviceAddress::from_native(device), channel)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput))
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        test
    ))]
    pub(crate) const fn from_l2cap_raw(device: [u8; 6], psm: u16, cid: u16) -> Result<Self, Error> {
        #[cfg(any(
            target_os = "linux",
            target_os = "freebsd",
            all(test, not(any(target_os = "netbsd", target_os = "dragonfly")))
        ))]
        let (psm, cid) = (u16::from_le(psm), u16::from_le(cid));
        #[cfg(any(target_os = "netbsd", target_os = "dragonfly"))]
        let (psm, cid) = (psm, cid);
        if !Self::valid_psm(psm) {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        Ok(Self::L2cap {
            device: BluetoothDeviceAddress::from_native(device),
            psm: NonZeroU16::new(psm),
            cid: NonZeroU16::new(cid),
        })
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    windows
))]
impl BluetoothDeviceAddress {
    const fn is_any(self) -> bool {
        self.0[0] == 0
            && self.0[1] == 0
            && self.0[2] == 0
            && self.0[3] == 0
            && self.0[4] == 0
            && self.0[5] == 0
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
#[expect(unsafe_code, reason = "implements SocketAddrArg for Bluetooth sockaddr layouts")]
mod unix {
    use super::{BluetoothAddress, BluetoothProtocol, Error, ErrorKind};
    use crate::abi::prefix;
    use core::mem::size_of;
    use zerocopy::FromBytes;

    #[cfg(target_os = "linux")]
    #[repr(C)]
    #[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, FromBytes)]
    struct SockAddrRfcomm {
        family: libc::sa_family_t,
        address: [u8; 6],
        channel: u8,
        pad: u8,
    }

    #[cfg(target_os = "freebsd")]
    #[repr(C)]
    #[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, FromBytes)]
    struct SockAddrRfcomm {
        len: u8,
        family: u8,
        address: [u8; 6],
        channel: u8,
    }

    #[cfg(any(target_os = "netbsd", target_os = "dragonfly"))]
    #[repr(C)]
    #[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, FromBytes)]
    struct SockAddrRfcomm {
        len: u8,
        family: libc::sa_family_t,
        address: [u8; 6],
        psm: u16,
        channel: u8,
        zero: [u8; 5],
    }

    #[cfg(target_os = "linux")]
    #[repr(C)]
    #[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, FromBytes)]
    struct SockAddrL2cap {
        family: libc::sa_family_t,
        psm: u16,
        address: [u8; 6],
        cid: u16,
        address_type: u8,
        pad: u8,
    }

    #[cfg(target_os = "freebsd")]
    #[repr(C)]
    #[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, FromBytes)]
    struct SockAddrL2cap {
        len: u8,
        family: u8,
        psm: u16,
        address: [u8; 6],
        cid: u16,
        address_type: u8,
        pad: u8,
    }

    #[cfg(any(target_os = "netbsd", target_os = "dragonfly"))]
    #[repr(C)]
    #[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, FromBytes)]
    struct SockAddrL2cap {
        len: u8,
        family: libc::sa_family_t,
        address: [u8; 6],
        psm: u16,
        channel: u8,
        zero: [u8; 5],
    }

    const _: () = {
        #[cfg(target_os = "linux")]
        {
            assert!(size_of::<SockAddrRfcomm>() == 10);
            assert!(size_of::<SockAddrL2cap>() == 14);
        }
        #[cfg(target_os = "freebsd")]
        {
            assert!(size_of::<SockAddrRfcomm>() == 9);
            assert!(size_of::<SockAddrL2cap>() == 14);
        }
        #[cfg(any(target_os = "netbsd", target_os = "dragonfly"))]
        {
            assert!(size_of::<SockAddrRfcomm>() == 16);
            assert!(size_of::<SockAddrL2cap>() == 16);
        }
    };

    // SAFETY: each callback receives an initialized target ABI sockaddr with its exact length.
    unsafe impl rustix::net::addr::SocketAddrArg for BluetoothAddress {
        unsafe fn with_sockaddr<R>(
            &self,
            f: impl FnOnce(
                *const rustix::net::addr::SocketAddrOpaque,
                rustix::net::addr::SocketAddrLen,
            ) -> R,
        ) -> R {
            let family = crate::num::bluetooth_sockaddr_family();
            match *self {
                BluetoothAddress::Rfcomm { device, channel } => {
                    #[cfg(target_os = "linux")]
                    let raw = SockAddrRfcomm {
                        family,
                        address: device.to_native(),
                        channel: channel.map_or(0, core::num::NonZeroU8::get),
                        pad: 0,
                    };
                    #[cfg(target_os = "freebsd")]
                    let raw = SockAddrRfcomm {
                        len: crate::num::size_u8::<SockAddrRfcomm>(),
                        family,
                        address: device.to_native(),
                        channel: channel.map_or(0, core::num::NonZeroU8::get),
                    };
                    #[cfg(any(target_os = "netbsd", target_os = "dragonfly"))]
                    let raw = SockAddrRfcomm {
                        len: crate::num::size_u8::<SockAddrRfcomm>(),
                        family,
                        address: device.to_native(),
                        psm: 0,
                        channel: channel.map_or(0, core::num::NonZeroU8::get),
                        zero: [0; 5],
                    };
                    let bytes = bytemuck::bytes_of(&raw);
                    f(bytes.as_ptr().cast(), crate::num::size_u32::<SockAddrRfcomm>())
                }
                BluetoothAddress::L2cap { device, psm, cid } => {
                    #[cfg(any(target_os = "netbsd", target_os = "dragonfly"))]
                    let _ = cid;
                    #[cfg(target_os = "linux")]
                    let raw = SockAddrL2cap {
                        family,
                        psm: psm.map_or(0, core::num::NonZeroU16::get).to_le(),
                        address: device.to_native(),
                        cid: cid.map_or(0, core::num::NonZeroU16::get).to_le(),
                        address_type: 0,
                        pad: 0,
                    };
                    #[cfg(target_os = "freebsd")]
                    let raw = SockAddrL2cap {
                        len: crate::num::size_u8::<SockAddrL2cap>(),
                        family,
                        psm: psm.map_or(0, core::num::NonZeroU16::get).to_le(),
                        address: device.to_native(),
                        cid: cid.map_or(0, core::num::NonZeroU16::get).to_le(),
                        address_type: 0,
                        pad: 0,
                    };
                    #[cfg(any(target_os = "netbsd", target_os = "dragonfly"))]
                    let raw = SockAddrL2cap {
                        len: crate::num::size_u8::<SockAddrL2cap>(),
                        family,
                        address: device.to_native(),
                        psm: psm.map_or(0, core::num::NonZeroU16::get),
                        channel: 0,
                        zero: [0; 5],
                    };
                    let bytes = bytemuck::bytes_of(&raw);
                    f(bytes.as_ptr().cast(), crate::num::size_u32::<SockAddrL2cap>())
                }
            }
        }
    }

    pub(super) fn decode(
        bytes: &[u8],
        protocol: BluetoothProtocol,
    ) -> Result<BluetoothAddress, Error> {
        match protocol {
            BluetoothProtocol::Rfcomm => {
                let raw = prefix::<SockAddrRfcomm>(bytes)
                    .ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
                BluetoothAddress::from_rfcomm_raw(raw.address, raw.channel)
            }
            BluetoothProtocol::L2cap => {
                let raw = prefix::<SockAddrL2cap>(bytes)
                    .ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
                #[cfg(any(target_os = "linux", target_os = "freebsd"))]
                {
                    BluetoothAddress::from_l2cap_raw(raw.address, raw.psm, raw.cid)
                }
                #[cfg(any(target_os = "netbsd", target_os = "dragonfly"))]
                {
                    BluetoothAddress::from_l2cap_raw(raw.address, raw.psm, 0)
                }
            }
        }
    }

    #[cfg(test)]
    #[expect(unsafe_code, reason = "tests the sockaddr encoder in its callback lifetime")]
    mod tests {
        include!("../../tests/unit/unix/net_bluetooth.rs");
    }
}

#[cfg(target_os = "linux")]
impl BluetoothProtocol {
    pub(crate) const fn as_raw(self) -> u32 {
        match self {
            Self::Rfcomm => 3,
            Self::L2cap => 0,
        }
    }
}

#[cfg(target_os = "freebsd")]
impl BluetoothProtocol {
    pub(crate) const fn as_raw(self) -> u32 {
        match self {
            Self::Rfcomm => 136,
            Self::L2cap => 135,
        }
    }
}

#[cfg(any(target_os = "netbsd", target_os = "dragonfly"))]
impl BluetoothProtocol {
    pub(crate) const fn as_raw(self) -> u32 {
        match self {
            Self::Rfcomm => 3,
            Self::L2cap => 2,
        }
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
pub(crate) fn decode_unix_sockaddr(
    bytes: &[u8],
    protocol: BluetoothProtocol,
) -> Result<BluetoothAddress, Error> {
    unix::decode(bytes, protocol)
}
