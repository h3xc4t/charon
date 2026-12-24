use super::*;

const TYPES: &[SocketType] = &[
    #[cfg(target_os = "linux")]
    SocketType::Rdm,
    SocketType::Stream,
    SocketType::Datagram,
    SocketType::SeqPacket,
    SocketType::Raw,
];

/// Whether charon hands the pair to the kernel.
fn accepted(domain: SocketDomain, kind: SocketType) -> bool {
    #[cfg(unix)]
    return crate::sys::unix::socket_parts(domain, kind).is_ok();
    #[cfg(windows)]
    return crate::sys::windows::creatable(domain, kind).is_some();
}

/// Whether charon leaves the types of this family to the kernel at run time.
const fn open_ended(domain: SocketDomain) -> bool {
    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    if matches!(domain, SocketDomain::Vsock) {
        return true;
    }
    cfg!(unix) && matches!(domain, SocketDomain::Ipv4 | SocketDomain::Ipv6 | SocketDomain::Unix)
}

/// The types and the run-time check agree. Where the run-time check leaves the type to the
/// kernel, the types can only be stricter.
#[test]
fn a_pair_compiles_only_if_a_submission_takes_it() {
    for &(domain, types) in FAMILIES {
        for kind in TYPES {
            let compiles = types.contains(kind);
            if compiles || !open_ended(domain) {
                assert_eq!(accepted(domain, *kind), compiles, "{domain:?} {kind:?}");
            }
        }
    }
}

/// The kernel has the IP and Unix-domain pairs, but for SCTP, which can be missing,
/// and IPv6 on Redox.
#[cfg(unix)]
#[cfg(not(miri))]
#[test]
fn the_kernel_has_the_common_pairs() {
    let ip = |domain| matches!(domain, SocketDomain::Ipv4 | SocketDomain::Ipv6);
    let pairs =
        FAMILIES.iter().flat_map(|(domain, types)| types.iter().map(|kind| (*domain, *kind)));
    for (domain, kind) in pairs {
        let sctp = ip(domain) && kind == SocketType::SeqPacket;
        let missing = cfg!(target_os = "redox") && domain == SocketDomain::Ipv6;
        if !sctp && !missing && (ip(domain) || domain == SocketDomain::Unix) {
            let socket = crate::sys::unix::new_socket(domain, kind);
            assert!(socket.is_ok(), "{domain:?} {kind:?}: {socket:?}");
        }
    }
}
