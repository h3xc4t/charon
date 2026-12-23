//! Socket addresses other than IP: what charon passes to the kernel reads back
//! as the same address, for every value.

use rustix::net::addr::SocketAddrArg;

use super::*;
use crate::net::{
    CanAddress, CanId, InterfaceIndex, J1939Pgn, NetlinkAddress, PacketAddress, PacketProtocol,
    SocketName, SystemAddress, VsockAddress,
};

/// Encodes `address` as for a system call and decodes those bytes.
fn read_back(address: &impl SocketAddrArg, can_protocol: Option<u32>) -> SocketName {
    let decode = |ptr: *const rustix::net::addr::SocketAddrOpaque, len| {
        // SAFETY: the encoder passes `len` initialized bytes, live for the call.
        let bytes =
            unsafe { core::slice::from_raw_parts(ptr.cast::<u8>(), crate::num::usize_from(len)) };
        decode_name_with_can_protocol(bytes, can_protocol)
    };
    // SAFETY: the closure only reads the bytes it is given.
    unsafe { address.with_sockaddr(decode) }.expect("a valid address")
}

fn interface() -> Option<InterfaceIndex> {
    let index: i32 = kani::any();
    kani::assume(index >= 0);
    InterfaceIndex::from_raw(index).expect("not negative")
}

fn can_id() -> CanId {
    let id = if kani::any() { CanId::standard(kani::any()) } else { CanId::extended(kani::any()) };
    kani::assume(id.is_some());
    id.expect("assumed")
}

#[kani::proof]
fn vsock_addresses_read_back() {
    let address = VsockAddress::new(kani::any(), kani::any());
    assert_eq!(read_back(&address, None), SocketName::Vsock(address));
}

#[kani::proof]
fn netlink_addresses_read_back() {
    let address = NetlinkAddress::new(kani::any(), kani::any());
    assert_eq!(read_back(&address, None), SocketName::Netlink(address));
}

#[kani::proof]
fn packet_addresses_read_back() {
    let address = PacketAddress::new(interface(), PacketProtocol::from_raw(kani::any()));
    assert_eq!(read_back(&address, None), SocketName::Packet(address));
}

#[kani::proof]
fn can_addresses_read_back() {
    let address = match kani::any::<u8>() {
        0 => CanAddress::raw(interface()),
        1 => CanAddress::iso_tp(interface(), can_id(), can_id()),
        _ => {
            let pgn = J1939Pgn::new(kani::any());
            kani::assume(pgn.is_some());
            let pgn = if kani::any() { J1939Pgn::ANY } else { pgn.expect("assumed") };
            CanAddress::j1939(interface(), kani::any(), pgn, kani::any())
        }
    };
    let protocol = Some(address.protocol().as_raw());
    assert_eq!(read_back(&address, protocol), SocketName::Can(address));
}

#[kani::proof]
#[kani::unwind(34)]
fn tipc_sockets_read_back() {
    let address = SystemAddress::tipc_socket(kani::any(), kani::any());
    assert_eq!(read_back(&address, None), SocketName::Tipc(address));
}

/// The bytes a kernel or a peer may report: decoded or refused, never read
/// past their end.
#[kani::proof]
#[kani::unwind(34)]
fn a_name_of_any_bytes_is_decoded_or_refused() {
    let storage: [u8; 28] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= storage.len());
    let bytes = &storage[..len];
    kani::assume(socket_family(bytes) != Some(libc::AF_UNIX));
    let protocol = kani::any();
    if let Ok(name) = decode_name_with_can_protocol(bytes, protocol) {
        assert!(!matches!(name, SocketName::Unix(_)));
    }
}
