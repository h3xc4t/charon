//! The pure halves of `ResolveDns` on the completion port
//! (`GetAddrInfoExW`): the host as the UTF-16 string Windows takes, and an
//! address Windows wrote as the `SocketAddr` it stands for. Compiled on
//! every target for tests and Miri; the driver (`sys::iocp`) uses them on
//! Windows only, with `Winsock`, the process's Winsock start-up.
#![cfg_attr(windows, allow(unsafe_code, reason = "WSAStartup (AGENTS §9)"))]

use core::ffi::CStr;
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use crate::error::{Error, ErrorKind};

/// Room for a host in UTF-16 code units, its NUL included. A DNS name has
/// at most 253 characters (254 with the root's dot, RFC 1035 §2.3.4), each
/// one unit; a longer host is no name a resolver could find.
pub(crate) const HOST_UNITS: usize = 256;

/// A host as `GetAddrInfoExW` takes it: UTF-16, NUL-terminated.
pub(crate) type WideHost = heapless::Vec<u16, HOST_UNITS>;

/// `host`, a UTF-8 string, as UTF-16 with a NUL.
///
/// # Errors
///
/// [`ErrorKind::InvalidInput`] if `host` is not UTF-8 or needs more than
/// [`HOST_UNITS`] units with its NUL.
pub(crate) fn wide_host(host: &CStr) -> Result<WideHost, Error> {
    let invalid = || Error::new(ErrorKind::InvalidInput);
    let host = host.to_str().map_err(|_| invalid())?;
    let mut wide = WideHost::new();
    for unit in host.encode_utf16().chain([0]) {
        wide.push(unit).map_err(|_| invalid())?;
    }
    Ok(wide)
}

/// `AF_INET` on Windows (`ws2def.h`).
pub(crate) const AF_INET: i32 = 2;
/// `AF_INET6` on Windows (`ws2def.h`); not Linux's 10.
pub(crate) const AF_INET6: i32 = 23;

/// Length of `SOCKADDR_IN` (`ws2def.h`): family, port, address, eight
/// bytes of padding.
const SOCKADDR_IN_LEN: usize = 16;
/// Length of `SOCKADDR_IN6` (`ws2ipdef.h`): family, port, flow
/// information, address, scope.
const SOCKADDR_IN6_LEN: usize = 28;

#[cfg(windows)]
const _: () = {
    use core::mem::offset_of;
    use windows_sys::Win32::Networking::WinSock as W;
    assert!(W::AF_INET == 2 && W::AF_INET6 == 23);
    assert!(size_of::<W::SOCKADDR_IN>() == SOCKADDR_IN_LEN);
    assert!(offset_of!(W::SOCKADDR_IN, sin_port) == 2);
    assert!(offset_of!(W::SOCKADDR_IN, sin_addr) == 4);
    assert!(size_of::<W::SOCKADDR_IN6>() == SOCKADDR_IN6_LEN);
    assert!(offset_of!(W::SOCKADDR_IN6, sin6_port) == 2);
    assert!(offset_of!(W::SOCKADDR_IN6, sin6_flowinfo) == 4);
    assert!(offset_of!(W::SOCKADDR_IN6, sin6_addr) == 8);
    assert!(offset_of!(W::SOCKADDR_IN6, Anonymous) == 24);
};

/// The address in `raw`, a socket address of `family` as Windows lays it
/// out, with `port`; `None` for a family other than IPv4 and IPv6, or
/// bytes too few for the family's. The family is read as the integer it
/// is (AGENTS §10).
pub(crate) fn address(family: i32, raw: &[u8], port: Option<u16>) -> Option<SocketAddr> {
    match family {
        AF_INET => {
            let record = crate::abi::prefix::<SockaddrIn>(raw)?;
            // The port and address are in network order, the address's own.
            let port = port.unwrap_or_else(|| u16::from_be(record.port));
            Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(record.ip), port)))
        }
        AF_INET6 => {
            let record = crate::abi::prefix::<SockaddrIn6>(raw)?;
            let port = port.unwrap_or_else(|| u16::from_be(record.port));
            // Flow information and scope as the fields hold them, as the
            // standard library converts them (and `sys::resolve` on Unix).
            let ip = Ipv6Addr::from(record.ip);
            Some(SocketAddr::V6(SocketAddrV6::new(ip, port, record.flowinfo, record.scope)))
        }
        _ => None,
    }
}

/// `SOCKADDR_IN` (`ws2def.h`) as integers.
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, zerocopy::FromBytes)]
struct SockaddrIn {
    family: u16,
    port: u16,
    ip: [u8; 4],
    zero: [u8; 8],
}

/// `SOCKADDR_IN6` (`ws2ipdef.h`) as integers.
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, zerocopy::FromBytes)]
struct SockaddrIn6 {
    family: u16,
    port: u16,
    flowinfo: u32,
    ip: [u8; 16],
    scope: u32,
}

const _: () = {
    use core::mem::offset_of;
    assert!(size_of::<SockaddrIn>() == SOCKADDR_IN_LEN);
    assert!(offset_of!(SockaddrIn, port) == 2 && offset_of!(SockaddrIn, ip) == 4);
    assert!(size_of::<SockaddrIn6>() == SOCKADDR_IN6_LEN);
    assert!(offset_of!(SockaddrIn6, flowinfo) == 4 && offset_of!(SockaddrIn6, ip) == 8);
    assert!(offset_of!(SockaddrIn6, scope) == 24);
};

/// Whether this process started Winsock, which `GetAddrInfoExW` needs, and
/// `getsockopt` when registration asks whether a pipe is a socket:
/// state of the process, so it lives in the
/// [`ProcessControlBlock`](crate::process::ProcessControlBlock) (AGENTS §11).
#[cfg(windows)]
#[derive(Debug, Default)]
pub(crate) struct Winsock {
    started: portable_atomic::AtomicBool,
}

#[cfg(windows)]
impl Winsock {
    pub(crate) const fn new() -> Self {
        Self { started: portable_atomic::AtomicBool::new(false) }
    }

    /// Starts Winsock 2.2 once, on the first lookup or pipe registration.
    /// `WSAStartup` counts its calls, so two threads racing here start it
    /// twice, harmlessly. It is never cleaned up: lookups may run until the
    /// process ends, and
    /// the system releases Winsock with the process.
    ///
    /// # Errors
    ///
    /// `WSAStartup`'s error; a later call tries again.
    pub(crate) fn start(&self) -> Result<(), Error> {
        use portable_atomic::Ordering;
        use windows_sys::Win32::Networking::WinSock::{WSADATA, WSAStartup};

        // Acquire: pairs with the Release below; nothing is published
        // but the flag, so this is for clarity, not need.
        if self.started.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut data = WSADATA::default();
        // SAFETY: `data` is writable; version 2.2.
        let code = unsafe { WSAStartup(0x0202, &raw mut data) };
        (code == 0).ok_or_else(|| Error::from_win32(code.cast_unsigned()))?;
        self.started.store(true, Ordering::Release);
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/unit/windows/sys/lookup.rs"]
mod tests;
