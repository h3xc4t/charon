//! Hyper-V socket identifiers and addresses (`AF_HYPERV`).

/// A Hyper-V partition or service GUID.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HyperVId(u128);

impl HyperVId {
    /// Any partition when listening (`HV_GUID_ZERO`).
    pub const ANY: Self = Self(0);
    /// Any child of this partition when listening (`HV_GUID_CHILDREN`).
    pub const CHILDREN: Self = Self(0x90db_8b89_0d35_4f79_8ce9_49ea_0ac8_b7cd);
    /// This partition (`HV_GUID_LOOPBACK`).
    pub const LOOPBACK: Self = Self(0xe0e1_6197_dd56_4a10_9195_5ee7_a155_a838);
    /// The partition hosting this one (`HV_GUID_PARENT`).
    pub const PARENT: Self = Self(0xa42e_7cda_d03f_480c_9cc2_a4de_20ab_b878);

    /// `HV_GUID_VSOCK_TEMPLATE`. The first field holds the port.
    const PORT_TEMPLATE: u128 = 0x0000_0000_facb_11e6_bd58_6400_6a79_86d3;

    /// The identifier whose textual digits are `digits` in hexadecimal.
    #[must_use]
    pub const fn new(digits: u128) -> Self {
        Self(digits)
    }

    /// The textual digits as one integer.
    #[must_use]
    pub const fn digits(self) -> u128 {
        self.0
    }

    /// The service that Linux and FreeBSD guests address by `port`.
    #[must_use]
    pub fn from_port(port: u32) -> Self {
        Self((u128::from(port) << 96) | Self::PORT_TEMPLATE)
    }

    /// The port of a service built by [`from_port`](Self::from_port).
    #[must_use]
    pub fn port(self) -> Option<u32> {
        let port = u32::try_from(self.0 >> 96).ok()?;
        (Self::from_port(port) == self).then_some(port)
    }
}

impl core::fmt::Debug for HyperVId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "HyperVId({:#034x})", self.0)
    }
}

/// A Hyper-V socket address: a partition and one of its services.
#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HyperVAddress {
    vm: HyperVId,
    service: HyperVId,
}

#[cfg(windows)]
impl HyperVAddress {
    /// An address from its partition and service.
    #[must_use]
    pub const fn new(vm: HyperVId, service: HyperVId) -> Self {
        Self { vm, service }
    }

    /// The partition.
    #[must_use]
    pub const fn vm(self) -> HyperVId {
        self.vm
    }

    /// The service.
    #[must_use]
    pub const fn service(self) -> HyperVId {
        self.service
    }
}

/// A Hyper-V socket address in a FreeBSD guest: a port, which selects the
/// service [`HyperVId::from_port`] names. The other end is always the host.
#[cfg(target_os = "freebsd")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HyperVAddress {
    port: u32,
}

#[cfg(target_os = "freebsd")]
impl HyperVAddress {
    /// The peer port of every accepted socket (`HVADDR_PORT_UNKNOWN`).
    /// Binding it takes this port literally and assigns no other.
    pub const PORT_UNKNOWN: u32 = u32::MAX;

    /// An address from its port.
    #[must_use]
    pub const fn new(port: u32) -> Self {
        Self { port }
    }

    /// The port.
    #[must_use]
    pub const fn port(self) -> u32 {
        self.port
    }

    /// The service the port selects.
    #[must_use]
    pub fn service(self) -> HyperVId {
        HyperVId::from_port(self.port)
    }
}

#[cfg(target_os = "freebsd")]
#[expect(unsafe_code, reason = "implements SocketAddrArg for sockaddr_hvs")]
mod freebsd {
    use super::HyperVAddress;
    use rustix::net::AddressFamily;

    /// `AF_HYPERV` (`sys/socket.h`), absent from `libc`.
    const AF_HYPERV: u8 = 43;
    pub(crate) const FAMILY: AddressFamily = AddressFamily::from_raw(43);

    /// `struct sockaddr_hvs` (`dev/hyperv/hvsock/hv_sock.h`). The kernel
    /// refuses any other length.
    #[repr(C)]
    #[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, zerocopy::FromBytes)]
    struct SockAddrHvs {
        len: u8,
        family: u8,
        pad: u16,
        port: u32,
        zero: [u8; 12],
    }

    const _: () = {
        assert!(size_of::<SockAddrHvs>() == 20);
        assert!(core::mem::offset_of!(SockAddrHvs, port) == 4);
    };

    // SAFETY: the callback receives an initialized sockaddr with its exact length.
    unsafe impl rustix::net::addr::SocketAddrArg for HyperVAddress {
        unsafe fn with_sockaddr<R>(
            &self,
            f: impl FnOnce(
                *const rustix::net::addr::SocketAddrOpaque,
                rustix::net::addr::SocketAddrLen,
            ) -> R,
        ) -> R {
            let raw = SockAddrHvs {
                len: crate::num::size_u8::<SockAddrHvs>(),
                family: AF_HYPERV,
                pad: 0,
                port: self.port,
                zero: [0; 12],
            };
            f((&raw const raw).cast(), crate::num::size_u32::<SockAddrHvs>())
        }
    }

    /// The address in the reported part of a `sockaddr` of this family.
    pub(crate) fn decode(bytes: &[u8]) -> Option<HyperVAddress> {
        let raw = crate::abi::prefix::<SockAddrHvs>(bytes)?;
        (raw.family == AF_HYPERV).then_some(HyperVAddress { port: raw.port })
    }

    /// Refuses a socket that already has a port. The kernel would insert it
    /// into its bound list again, which makes the list a cycle.
    pub(crate) fn require_unbound(fd: std::os::fd::BorrowedFd<'_>) -> rustix::io::Result<()> {
        if rustix::net::getsockname(fd)?.address_family() == FAMILY {
            return Err(rustix::io::Errno::INVAL);
        }
        Ok(())
    }

    #[cfg(test)]
    #[test]
    fn sockaddr_round_trips_and_rejects_truncation() {
        use rustix::net::addr::SocketAddrArg as _;
        let address = HyperVAddress::new(0x0102_0304);
        let copy = |raw: *const rustix::net::addr::SocketAddrOpaque, len| {
            assert_eq!(len, 20);
            // SAFETY: `raw` names 20 initialized bytes.
            unsafe { raw.cast::<[u8; 20]>().read() }
        };
        // SAFETY: the callback reads only the bytes passed to it.
        let bytes = unsafe { address.with_sockaddr(copy) };
        assert_eq!(bytes[..2], [20, 43]);
        assert_eq!(decode(&bytes), Some(address));
        for short in 0..bytes.len() {
            assert_eq!(decode(&bytes[..short]), None);
        }
    }
}

#[cfg(target_os = "freebsd")]
pub(crate) use freebsd::{FAMILY, decode, require_unbound};
