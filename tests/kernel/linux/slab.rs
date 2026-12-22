use super::*;

/// Without reserved huge pages, asking for them fails instead of
/// quietly mapping base pages. A kernel without hugetlb reports no pool;
/// the test says so and returns.
#[test]
#[expect(clippy::print_stderr, reason = "a skipped fixture says so in the test log")]
#[cfg(all(target_os = "linux", not(miri)))]
fn huge_pages_fail_rather_than_fall_back() {
    let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap();
    let Some(free) = meminfo.lines().find_map(|line| line.strip_prefix("HugePages_Free:")) else {
        eprintln!("huge_pages_fail_rather_than_fall_back: no hugetlb support, skipped");
        return;
    };
    let reserved = free.trim().parse::<u64>().unwrap();
    let order = GranuleOrder::new(21).unwrap();
    let slab = Slab::new(order, 1, PageSize::Huge);
    if reserved == 0 {
        assert!(slab.is_err(), "no huge page is free");
    } else if let Ok(slab) = slab {
        assert_eq!(slab.range().1 % (2 << 20), 0);
    }
}

#[test]
fn giant_pages_fail_rather_than_fall_back() {
    let order = GranuleOrder::new(30).unwrap();
    let free =
        std::fs::read_to_string("/sys/kernel/mm/hugepages/hugepages-1048576kB/free_hugepages")
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(0);
    let slab = Slab::new(order, 1, PageSize::Giant);
    if free == 0 {
        assert!(slab.is_err(), "no 1 GiB page is free");
    } else if let Ok(slab) = slab {
        let slice = slab.take().unwrap();
        assert_eq!(slice.page_size(), PageSize::Giant);
        assert!(slice.contiguous());
        assert_eq!(slice.as_ptr().as_ptr().addr() % (1 << 30), 0);
    }
}

#[test]
#[ignore = "requires one free 2 MiB and one free 1 GiB hugetlb page and allocation permission"]
fn hugetlb_positive_exact_sizes() {
    for (order, size) in [(21, PageSize::Huge), (30, PageSize::Giant)] {
        let slab =
            Slab::new(GranuleOrder::new(order).unwrap(), 1, size).expect("reserved huge page");
        let mut buffer = IoBuf::new(slab.take().expect("slice"));
        assert_eq!(buffer.page_size(), size);
        assert!(buffer.contiguous());
        assert_eq!(buffer.fill_from(b"hugetlb"), 7);
        assert_eq!(buffer.as_slice(), b"hugetlb");
    }
}

/// A kernel built without transparent huge pages refuses the advice; the
/// test says so and returns.
#[test]
#[expect(clippy::print_stderr, reason = "a skipped fixture says so in the test log")]
fn transparent_huge_pages_keep_base_page_contract() {
    if !std::path::Path::new("/sys/kernel/mm/transparent_hugepage").exists() {
        eprintln!("transparent_huge_pages_keep_base_page_contract: no support, skipped");
        return;
    }
    let slab = Slab::new_transparent_huge(GranuleOrder::new(21).unwrap(), 1).expect("THP advice");
    let slice = slab.take().unwrap();
    assert_eq!(slice.page_size(), PageSize::Base);
    assert!(!slice.contiguous());
    assert_eq!(slice.numa_node(), None);
    let mut buffer = IoBuf::new(slice);
    assert_eq!(buffer.fill_from(b"THP"), 3);
    assert_eq!(buffer.as_slice(), b"THP");
}

#[test]
fn numa_rejects_an_out_of_range_node() {
    let result = Slab::new_on_node(GranuleOrder::new(12).unwrap(), 1, PageSize::Base, u32::MAX);
    assert_eq!(result.expect_err("invalid node").kind(), ErrorKind::InvalidInput);
}

#[test]
#[ignore = "requires Linux NUMA policy support and node 0 in the allowed cpuset"]
fn numa_node_zero_is_reported_by_the_backing() {
    let slab =
        Slab::new_on_node(GranuleOrder::new(12).unwrap(), 1, PageSize::Base, 0).expect("node 0");
    let mut buffer = IoBuf::new(slab.take().unwrap());
    assert_eq!(buffer.numa_node(), Some(0));
    assert_eq!(buffer.fill_from(b"node"), 4);
    assert_eq!(buffer.as_slice(), b"node");
}

/// A huge-page slab bound to a node is populated at creation, so a node
/// without free huge pages fails here instead of with SIGBUS on first
/// touch.
#[test]
#[ignore = "requires Linux NUMA policy support and node 0 in the allowed cpuset"]
fn numa_huge_pages_are_exact_or_out_of_memory() {
    let free = std::fs::read_to_string(
        "/sys/devices/system/node/node0/hugepages/hugepages-2048kB/free_hugepages",
    )
    .ok()
    .and_then(|value| value.trim().parse::<u64>().ok())
    .unwrap_or(0);
    match Slab::new_on_node(GranuleOrder::new(21).unwrap(), 1, PageSize::Huge, 0) {
        Ok(slab) => {
            assert!(free > 0, "node 0 had no free huge page");
            let mut buffer = IoBuf::new(slab.take().unwrap());
            assert_eq!(buffer.numa_node(), Some(0));
            assert_eq!(buffer.fill_from(b"node"), 4);
            assert_eq!(buffer.as_slice(), b"node");
        }
        Err(error) => {
            assert_eq!(free, 0, "refused with free huge pages: {error:?}");
            assert_eq!(error.kind(), ErrorKind::OutOfMemory);
        }
    }
}
