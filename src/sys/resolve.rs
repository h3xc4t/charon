//! Name lookups for `ResolveDns`, through `libc`'s `getaddrinfo(3)`, since
//! `rustix` has no resolver and the standard library's
//! (`ToSocketAddrs`) turns every resolver error but `EAI_SYSTEM` into one
//! uncategorised error, so "no such name" and "try again" look the same.
//! Runs on a pool worker only (`Quirks::DNS_MAY_BLOCK`, Q5): the call may
//! wait without bound.
#![allow(unsafe_code, reason = "libc calls for getaddrinfo and freeaddrinfo (AGENTS §9)")]

use core::ffi::{CStr, c_int};
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use core::ptr::{self, NonNull};

use crate::error::{Error, ErrorKind};
use crate::num::usize_from;
use crate::op::SocketDomain;
use crate::path::Addrs;

/// The addresses of `host`, each with `port`, of `family` or of both: the
/// first [`AddrBuf::CAPACITY`](crate::path::AddrBuf::CAPACITY) kept, all
/// counted.
///
/// # Errors
///
/// The resolver's failure, mapped by [`gai_error`].
pub(crate) fn resolve(
    host: &CStr,
    port: u16,
    family: Option<SocketDomain>,
) -> Result<Addrs, Error> {
    let family = match family {
        None => libc::AF_UNSPEC,
        Some(SocketDomain::Ipv4) => libc::AF_INET,
        Some(SocketDomain::Ipv6) => libc::AF_INET6,
    };
    // One socket type, so each address comes back once rather than once
    // per type; no flags, so no `AI_ADDRCONFIG` filtering of loopback names.
    let hints = libc::addrinfo {
        ai_flags: 0,
        ai_family: family,
        ai_socktype: libc::SOCK_STREAM,
        ai_protocol: 0,
        ai_addrlen: 0,
        ai_canonname: ptr::null_mut(),
        ai_addr: ptr::null_mut(),
        ai_next: ptr::null_mut(),
    };
    let mut list = ptr::null_mut();
    // SAFETY: `host` is NUL-terminated, a null service is allowed, `hints`
    // is a valid `addrinfo` with null pointers, and `list` is writable.
    let code =
        unsafe { libc::getaddrinfo(host.as_ptr(), ptr::null(), &raw const hints, &raw mut list) };
    if code != 0 {
        return Err(gai_error(code));
    }
    // A success with no list is no address.
    let list = List(NonNull::new(list).ok_or(Error::new(ErrorKind::NotFound))?);
    Ok(Addrs::collect(list.iter().filter_map(|entry| address(entry, port))))
}

/// A list `getaddrinfo` returned, freed once, by `drop`.
struct List(NonNull<libc::addrinfo>);

impl List {
    fn iter(&self) -> impl Iterator<Item = &libc::addrinfo> {
        // SAFETY: the head is a live entry of the list, which lives as long
        // as `self`.
        let head = unsafe { self.0.as_ref() };
        core::iter::successors(Some(head), |entry| {
            // SAFETY: `ai_next` is null or the next live entry of the same
            // list.
            unsafe { entry.ai_next.as_ref() }
        })
    }
}

impl Drop for List {
    fn drop(&mut self) {
        // SAFETY: the list came from a successful `getaddrinfo` and is freed
        // only here.
        unsafe { libc::freeaddrinfo(self.0.as_ptr()) };
    }
}

/// The address of one entry, with `port`; `None` for a family other than
/// IPv4 and IPv6, or an address shorter than its family's. The family is
/// read as the integer it is (AGENTS §10).
fn address(entry: &libc::addrinfo, port: u16) -> Option<SocketAddr> {
    let len = usize_from(entry.ai_addrlen);
    if entry.ai_addr.is_null() {
        return None;
    }
    match entry.ai_family {
        libc::AF_INET if len >= size_of::<libc::sockaddr_in>() => {
            // SAFETY: the resolver wrote a `sockaddr_in` of this length;
            // read unaligned, as nothing promises the alignment.
            let raw = unsafe { entry.ai_addr.cast::<libc::sockaddr_in>().read_unaligned() };
            // `s_addr` is in network order, its bytes the address's.
            let ip = Ipv4Addr::from(raw.sin_addr.s_addr.to_ne_bytes());
            Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 if len >= size_of::<libc::sockaddr_in6>() => {
            // SAFETY: as for `AF_INET`, a `sockaddr_in6`.
            let raw = unsafe { entry.ai_addr.cast::<libc::sockaddr_in6>().read_unaligned() };
            let ip = Ipv6Addr::from(raw.sin6_addr.s6_addr);
            // As the standard library converts it.
            Some(SocketAddr::V6(SocketAddrV6::new(ip, port, raw.sin6_flowinfo, raw.sin6_scope_id)))
        }
        _ => None,
    }
}

/// glibc's code for a name with no address of the family asked for
/// (`netdb.h`, under `__USE_GNU`), which the `libc` crate leaves out.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const EAI_ADDRFAMILY: c_int = -9;

/// A resolver error as an [`Error`]. The `EAI_*` codes are not `errno`
/// values, so the error carries no OS code, except for `EAI_SYSTEM`, which
/// says `errno` holds the reason.
fn gai_error(code: c_int) -> Error {
    let kind = match code {
        libc::EAI_SYSTEM => return std::io::Error::last_os_error().into(),
        libc::EAI_NONAME => ErrorKind::NotFound,
        // glibc: the name exists but has no address (of the family).
        #[cfg(target_os = "linux")]
        libc::EAI_NODATA => ErrorKind::NotFound,
        // glibc: the name has addresses, none of the family asked for.
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        EAI_ADDRFAMILY => ErrorKind::NotFound,
        libc::EAI_AGAIN => ErrorKind::TryAgain,
        libc::EAI_FAMILY | libc::EAI_SOCKTYPE | libc::EAI_SERVICE | libc::EAI_BADFLAGS => {
            ErrorKind::InvalidInput
        }
        // `EAI_FAIL` (a name server refused for good), `EAI_MEMORY`,
        // `EAI_OVERFLOW` and codes this crate does not know.
        _ => ErrorKind::Other,
    };
    Error::new(kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolver_errors_are_classified() {
        assert_eq!(gai_error(libc::EAI_NONAME).kind(), ErrorKind::NotFound);
        assert_eq!(gai_error(libc::EAI_AGAIN).kind(), ErrorKind::TryAgain);
        assert_eq!(gai_error(libc::EAI_FAMILY).kind(), ErrorKind::InvalidInput);
        assert_eq!(gai_error(libc::EAI_FAIL), Error::new(ErrorKind::Other));
        assert_eq!(gai_error(libc::EAI_NONAME).os_code(), 0, "not an errno");
    }
}
