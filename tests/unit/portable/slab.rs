use super::*;
use crate::buf::IoBuf;

fn slab(count: u32) -> Slab {
    Slab::new(GranuleOrder::new(12).unwrap(), count, PageSize::Base).unwrap()
}

/// The CPU may load and store a slab's slices, so a copy may use one
/// at either end.
#[test]
fn slices_allow_cpu_loads_and_stores() {
    assert_eq!(slab(1).take().unwrap().cpu_view(), CpuView::ReadWrite);
}

#[test]
fn slices_are_disjoint_granules() {
    let slab = slab(3);
    let (a, b, c) = (slab.take().unwrap(), slab.take().unwrap(), slab.take().unwrap());
    assert!(slab.take().is_none(), "all three granules are out");
    let mut addresses = [a.as_ptr(), b.as_ptr(), c.as_ptr()].map(|p| p.as_ptr().addr());
    addresses.sort_unstable();
    assert!(addresses.array_windows().all(|&[low, high]| high - low >= slab.granule()));

    let mut buf = IoBuf::new(a);
    buf.fill_from(&[7; 4096]);
    assert!(IoBuf::new(b).initialized_slice().iter().all(|&byte| byte == 0), "untouched");
    assert_eq!(buf.as_slice(), [7; 4096]);
    assert_eq!(slab.available(), 1, "`b` was dropped with its buffer");
    drop((buf, c));
    assert_eq!(slab.available(), 3);
}

/// A slab smaller than a page still maps whole pages of the running
/// system, whose size differs between kernels.
#[test]
fn the_mapping_is_whole_system_pages() {
    let page = sys::os::page_size();
    let slab = Slab::new(GranuleOrder::new(6).unwrap(), 3, PageSize::Base).unwrap();
    assert_eq!(slab.range().1, page);
}

#[test]
fn stale_regions_miss() {
    let slab = slab(1);
    let first = slab.take().unwrap();
    let old = first.region();
    assert!(slab.is_live(old));
    drop(first);
    assert!(!slab.is_live(old));
    let second = slab.take().unwrap();
    assert_eq!(second.region().index(), old.index(), "the granule is reused");
    assert_ne!(second.region(), old);
    assert!(!slab.is_live(old));
}

#[test]
fn invalid_sizes_are_rejected() {
    let order = GranuleOrder::new(12).unwrap();
    assert_eq!(Slab::new(order, 0, PageSize::Base).unwrap_err().kind(), ErrorKind::InvalidInput);
    // 2^62 bytes: fits a 64-bit `usize` (on 32 bits it overflows and is
    // `InvalidInput`), but no system maps it; that is an error, not a
    // panic.
    // (Miri cannot attempt the mapping at all.)
    #[cfg(not(miri))]
    assert!(
        Slab::new(GranuleOrder::new(GranuleOrder::MAX).unwrap(), u32::MAX, PageSize::Base).is_err()
    );
    assert_eq!(GranuleOrder::new(GranuleOrder::MAX + 1), None);
}

#[test]
fn a_leaked_slice_keeps_the_mapping() {
    let slab = slab(1);
    let (base, _) = slab.range();
    let _leaked = core::mem::ManuallyDrop::new(slab.take().unwrap());
    drop(slab);
    // Still mapped: reading it does not fault (Miri checks the access).
    // SAFETY: the mapping was deliberately not unmapped.
    assert_eq!(unsafe { base.as_ptr().read() }, 0);
}

#[cfg(all(target_os = "linux", not(miri)))]
#[path = "../../kernel/linux/slab.rs"]
mod linux;

#[cfg(all(target_os = "freebsd", not(miri)))]
#[path = "../../kernel/freebsd/slab.rs"]
mod freebsd;

#[cfg(all(target_os = "macos", not(miri)))]
#[path = "../../kernel/macos/slab.rs"]
mod macos;
