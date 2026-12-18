use super::*;

// `KernelPath` has no proof: `CString::from_raw` and `CStr::from_ptr`
// call the C `strlen`, which Kani cannot execute. Its ownership stays
// covered by Miri (`round_trips_without_copying`, `drops_once`).

/// Lists one past the capacity: enough to cross it, small enough to
/// unwind.
const MAX_FOUND: usize = AddrBuf::CAPACITY + 1;

/// For any count of addresses up to `MAX_FOUND`: all are counted, the
/// first ones up to the capacity are kept in order, so truncation is
/// never silent; and a worker's write reads back through the buffer.
#[kani::proof]
#[kani::unwind(19)]
fn addresses_are_kept_in_order_and_all_counted() {
    use core::net::{Ipv4Addr, SocketAddrV4};
    let count: usize = kani::any();
    kani::assume(count <= MAX_FOUND);
    let address = |n: usize| {
        let port = u16::try_from(n).unwrap_or(u16::MAX);
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
    };
    let addrs = Addrs::collect((0..count).map(address));
    assert_eq!(addrs.found(), count);
    assert_eq!(addrs.kept.len(), count.min(AddrBuf::CAPACITY));
    if let Some(index) = kani::any::<Option<usize>>().filter(|&i| i < addrs.kept.len()) {
        assert_eq!(addrs.kept.get(index), Some(&address(index)));
    }
    let buf = AddrBuf::try_new().expect("allocate");
    // SAFETY: nothing else accesses the buffer.
    unsafe { buf.raw().write(addrs) };
    assert_eq!(buf.found(), count);
    assert_eq!(buf.truncated(), count > AddrBuf::CAPACITY);
}

#[cfg(target_os = "linux")]
#[path = "../linux/path.rs"]
mod linux;
