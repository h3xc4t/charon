//! Typed bind and connect addresses. Keep padding initialized when copying
//! the native layout into an asynchronous operation slot.
use super::{Error, invalid};

/// A target-specific address for system socket bind and connect operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(align(8))]
pub struct SystemAddress {
    bytes: [u8; 32],
    len: u8,
}

/// Visibility of a published TIPC service.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TipcScope {
    /// Visible throughout the cluster.
    Cluster = 2,
    /// Visible only on this node.
    Node = 3,
}

#[cfg(target_os = "linux")]
impl TipcScope {
    const fn value(self) -> u8 {
        match self {
            Self::Cluster => 2,
            Self::Node => 3,
        }
    }
}

#[cfg(target_os = "linux")]
impl SystemAddress {
    // linux/tipc.h, sockaddr_tipc
    fn tipc(kind: u8, scope: u8, words: [u32; 3]) -> Self {
        let mut bytes = [0; 32];
        bytes[..2].copy_from_slice(&rustix::net::AddressFamily::TIPC.as_raw().to_ne_bytes());
        bytes[2] = kind;
        bytes[3] = scope;
        for (out, word) in bytes[4..16].as_chunks_mut::<4>().0.iter_mut().zip(words) {
            out.copy_from_slice(&word.to_ne_bytes());
        }
        Self { bytes, len: 16 }
    }

    /// A named TIPC service in the default lookup domain.
    ///
    /// # Errors
    /// Service types below `TIPC_RESERVED_TYPES` (64) belong to the kernel.
    pub fn service(scope: TipcScope, service: u32, instance: u32) -> Result<Self, Error> {
        if service < 64 {
            return Err(invalid(()));
        }
        Ok(Self::tipc(2, scope.value(), [service, instance, 0]))
    }

    /// A TIPC publication with inclusive instance bounds.
    ///
    /// # Errors
    /// Rejects reserved service types and reversed ranges.
    pub fn service_range(
        scope: TipcScope,
        service: u32,
        low: u32,
        high: u32,
    ) -> Result<Self, Error> {
        if service < 64 || low > high {
            return Err(invalid(()));
        }
        Ok(Self::tipc(1, scope.value(), [service, low, high]))
    }

    /// A resolved TIPC port reference and node.
    #[must_use]
    pub fn tipc_socket(port: core::num::NonZeroU32, node: u32) -> Self {
        Self::tipc(3, 0, [port.get(), node, 0])
    }

    // net/af_ieee802154.h, sockaddr_ieee802154. The inner struct
    // starts at offset four and its address union at offset ten.
    fn radio(pan: u16, kind: i32, address: &[u8]) -> Self {
        let mut bytes = [0; 32];
        bytes[..2].copy_from_slice(&rustix::net::AddressFamily::IEEE802154.as_raw().to_ne_bytes());
        bytes[4..8].copy_from_slice(&kind.to_ne_bytes());
        bytes[8..10].copy_from_slice(&pan.to_ne_bytes());
        for (out, byte) in bytes[10..18].iter_mut().zip(address) {
            *out = *byte;
        }
        Self { bytes, len: 20 }
    }

    /// IEEE 802.15.4 short address, including broadcast.
    #[must_use]
    pub fn radio_short(pan: u16, address: u16) -> Self {
        Self::radio(pan, 2, &address.to_ne_bytes())
    }

    /// IEEE 802.15.4 extended address in native hwaddr byte order.
    #[must_use]
    pub fn radio_extended(pan: u16, address: [u8; 8]) -> Self {
        Self::radio(pan, 3, &address)
    }
}

#[cfg(target_os = "macos")]
impl SystemAddress {
    /// An Apple kernel control resolved by [`super::system::control_id`].
    /// Unit zero lets the controller choose a unit.
    ///
    /// # Errors
    /// Rejects a zero controller identifier.
    pub fn control(id: u32, unit: u32) -> Result<Self, Error> {
        const _: () = assert!(size_of::<libc::sockaddr_ctl>() == 32);
        if id == 0 {
            return Err(invalid(()));
        }
        let mut bytes = [0; 32];
        bytes[0] = 32;
        bytes[1] = u8::try_from(libc::AF_SYSTEM).map_err(invalid)?;
        bytes[2..4].copy_from_slice(&2_u16.to_ne_bytes()); // AF_SYS_KERNCONTROL
        bytes[4..8].copy_from_slice(&id.to_ne_bytes());
        bytes[8..12].copy_from_slice(&unit.to_ne_bytes());
        Ok(Self { bytes, len: 32 })
    }

    /// A named interface for an NDRV bind.
    ///
    /// # Errors
    /// Rejects empty names, embedded NUL or missing terminator space.
    pub fn ndrv(name: &[u8]) -> Result<Self, Error> {
        const _: () = assert!(libc::IFNAMSIZ == 16);
        if name.is_empty() || name.len() >= libc::IFNAMSIZ || name.contains(&0) {
            return Err(invalid(()));
        }
        let mut bytes = [0; 32];
        bytes[0] = 18;
        bytes[1] = u8::try_from(libc::AF_NDRV).map_err(invalid)?;
        for (out, byte) in bytes[2..18].iter_mut().zip(name) {
            *out = *byte;
        }
        Ok(Self { bytes, len: 18 })
    }
}

#[expect(unsafe_code, reason = "target-specific sockaddr layouts absent from rustix")]
// SAFETY: private constructors initialize every byte including ABI padding.
// Each length fits the aligned storage borrowed for the callback.
unsafe impl rustix::net::addr::SocketAddrArg for SystemAddress {
    unsafe fn with_sockaddr<R>(
        &self,
        f: impl FnOnce(
            *const rustix::net::addr::SocketAddrOpaque,
            rustix::net::addr::SocketAddrLen,
        ) -> R,
    ) -> R {
        f(self.bytes.as_ptr().cast(), self.len.into())
    }
}
