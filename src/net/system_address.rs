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
pub enum TipcScope {
    /// Visible throughout the cluster.
    Cluster,
    /// Visible only on this node.
    Node,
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

/// `sockaddr_tipc` (`linux/tipc.h`, 16 bytes), which the libc crate lacks,
/// followed by the rest of the storage.
#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod)]
struct Tipc {
    family: u16,
    kind: u8,
    scope: u8,
    words: [u32; 3],
    tail: [u8; 16],
}

/// `sockaddr_ieee802154` (`net/af_ieee802154.h`, 20 bytes), which the libc
/// crate lacks: the inner address starts at offset four and its union at
/// ten. The rest of the storage follows.
#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod)]
struct Radio {
    family: u16,
    pad: u16,
    kind: i32,
    pan: u16,
    address: [u8; 8],
    tail: [u8; 2],
    spare: [u8; 12],
}

#[cfg(target_os = "linux")]
const _: () = {
    use core::mem::offset_of;
    assert!(offset_of!(Tipc, tail) == 16);
    assert!(offset_of!(Radio, kind) == 4 && offset_of!(Radio, pan) == 8);
    assert!(offset_of!(Radio, address) == 10 && offset_of!(Radio, spare) == 20);
};

/// `sockaddr_ctl` (`sys/kern_control.h`).
#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod)]
struct Control {
    len: u8,
    family: u8,
    system: u16,
    id: u32,
    unit: u32,
    reserved: [u32; 5],
}

#[cfg(target_os = "macos")]
const _: () = {
    use core::mem::offset_of;
    use libc::sockaddr_ctl as Native;
    assert!(size_of::<Control>() == size_of::<Native>());
    assert!(offset_of!(Control, system) == offset_of!(Native, ss_sysaddr));
    assert!(offset_of!(Control, id) == offset_of!(Native, sc_id));
    assert!(offset_of!(Control, unit) == offset_of!(Native, sc_unit));
};

#[cfg(target_os = "linux")]
impl SystemAddress {
    const fn tipc(kind: u8, scope: u8, words: [u32; 3]) -> Self {
        let family = rustix::net::AddressFamily::TIPC.as_raw();
        let record = Tipc { family, kind, scope, words, tail: [0; 16] };
        Self { bytes: bytemuck::must_cast(record), len: 16 }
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
    pub const fn tipc_socket(port: core::num::NonZeroU32, node: u32) -> Self {
        Self::tipc(3, 0, [port.get(), node, 0])
    }

    /// The TIPC socket the kernel reported. `None` for service names, which
    /// it reports for no socket, and other families.
    pub(crate) fn from_tipc_name(bytes: &[u8]) -> Option<Self> {
        let mut storage = [0; 32];
        storage.get_mut(..16)?.copy_from_slice(bytes.get(..16)?);
        let record: Tipc = bytemuck::must_cast(storage);
        let [port, node, _] = record.words;
        if record.family != rustix::net::AddressFamily::TIPC.as_raw() || record.kind != 3 {
            return None;
        }
        Some(Self::tipc_socket(core::num::NonZeroU32::new(port)?, node))
    }

    /// Whether this names one TIPC socket, not a service.
    #[cfg(feature = "quic")]
    pub(crate) fn is_tipc_socket(&self) -> bool {
        Self::from_tipc_name(&self.bytes) == Some(*self)
    }

    /// The kernel's topology service (`TIPC_TOP_SRV`).
    #[cfg(feature = "quic")]
    pub(crate) const TIPC_TOPOLOGY: Self = Self::tipc(2, 0, [1, 1, 0]);

    fn radio(pan: u16, kind: i32, address: &[u8]) -> Self {
        let family = rustix::net::AddressFamily::IEEE802154.as_raw();
        let mut record =
            Radio { family, pad: 0, kind, pan, address: [0; 8], tail: [0; 2], spare: [0; 12] };
        for (out, byte) in record.address.iter_mut().zip(address) {
            *out = *byte;
        }
        Self { bytes: bytemuck::must_cast(record), len: 20 }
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

    /// The PAN and node of an IEEE 802.15.4 address. `None` for a TIPC name.
    #[cfg(feature = "quic")]
    pub(crate) const fn as_radio(&self) -> Option<(u16, RadioNode)> {
        let record: Radio = bytemuck::must_cast(self.bytes);
        if record.family != rustix::net::AddressFamily::IEEE802154.as_raw() {
            return None;
        }
        let [a, b, ..] = record.address;
        match record.kind {
            2 => Some((record.pan, RadioNode::Short(u16::from_ne_bytes([a, b])))),
            3 => Some((record.pan, RadioNode::Extended(record.address))),
            _ => None,
        }
    }

    /// The IEEE 802.15.4 source a receive reported, in the form the
    /// constructors build. `None` for a frame without a source.
    #[cfg(feature = "quic")]
    pub(crate) fn from_radio_source(address: &rustix::net::SocketAddrAny) -> Option<Self> {
        let len = usize::try_from(address.addr_len()).ok()?;
        // SAFETY: the kernel initialized `addr_len` bytes of the storage that
        // `address` owns, and the borrow outlives this slice.
        #[expect(unsafe_code, reason = "rustix has no view of this family's address")]
        let reported = unsafe { core::slice::from_raw_parts(address.as_ptr().cast::<u8>(), len) };
        let mut bytes = [0; 32];
        bytes.get_mut(..20)?.copy_from_slice(reported.get(..20)?);
        let (pan, node) = Self { bytes, len: 20 }.as_radio()?;
        Some(match node {
            RadioNode::Short(address) => Self::radio_short(pan, address),
            RadioNode::Extended(address) => Self::radio_extended(pan, address),
        })
    }
}

/// A node's IEEE 802.15.4 address within its PAN.
#[cfg(all(feature = "quic", target_os = "linux"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RadioNode {
    Short(u16),
    Extended([u8; 8]),
}

#[cfg(target_os = "macos")]
impl SystemAddress {
    /// An Apple kernel control resolved by [`super::system::control_id`].
    /// Unit zero lets the controller choose a unit.
    ///
    /// # Errors
    /// Rejects a zero controller identifier.
    pub fn control(id: u32, unit: u32) -> Result<Self, Error> {
        if id == 0 {
            return Err(invalid(()));
        }
        let record = Control {
            len: 32,
            family: u8::try_from(libc::AF_SYSTEM).map_err(invalid)?,
            system: 2, // AF_SYS_KERNCONTROL
            id,
            unit,
            reserved: [0; 5],
        };
        Ok(Self { bytes: bytemuck::must_cast(record), len: 32 })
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
