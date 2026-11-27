use super::*;

/// Without reserved huge pages, asking for them fails instead of
/// quietly mapping base pages.
#[test]
#[cfg(all(target_os = "linux", not(miri)))]
fn huge_pages_fail_rather_than_fall_back() {
    let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap();
    let reserved = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("HugePages_Free:"))
        .and_then(|count| count.trim().parse::<u64>().ok())
        .unwrap();
    let order = GranuleOrder::new(21).unwrap();
    let slab = Slab::new(order, 1, PageSize::Huge);
    if reserved == 0 {
        assert!(slab.is_err(), "no huge page is free");
    } else if let Ok(slab) = slab {
        assert_eq!(slab.range().1 % (2 << 20), 0);
    }
}
