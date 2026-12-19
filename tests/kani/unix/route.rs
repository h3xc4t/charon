use super::*;

#[cfg(target_os = "linux")]
mod netlink_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(6)]
    fn netlink_records_terminate_and_align_safely() {
        let len: usize = kani::any();
        kani::assume(len <= 64);
        let buf: [u8; 64] = kani::any();
        let seq: u32 = kani::any();
        let pid: u32 = kani::any();
        let mut tracker = NetlinkReplyTracker::new(pid, seq, 4);
        let mut steps = 0_u32;
        for item in NetlinkRecords::new(&buf[..len]) {
            steps += 1;
            assert!(steps <= 4);
            if let Ok(rec) = item {
                assert!(rec.payload.len() <= len);
                let _ = tracker.observe(&rec);
            }
        }
    }

    #[kani::proof]
    fn netlink_align_len_rejects_high_overflow() {
        let len: usize = kani::any();
        let aligned = NetlinkHeader::align_len(len);
        if len > usize::MAX - 3 {
            assert!(aligned.is_none());
        } else {
            let out = aligned.expect("no overflow");
            assert!(out >= len && out % 4 == 0 && out - len < 4);
        }
    }
}

#[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
mod route_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(8)]
    fn route_records_terminate_within_cap() {
        let len: usize = kani::any();
        kani::assume(len <= 24);
        let buf: [u8; 24] = kani::any();
        let pid: i32 = kani::any();
        let seq: i32 = kani::any();
        let mut tracker = RouteReplyTracker::new(pid, seq, 4);
        let mut steps = 0_u32;
        for item in RouteRecords::new(&buf[..len]) {
            steps += 1;
            assert!(steps <= 6);
            if let Ok(rec) = item {
                assert!(rec.raw.len() <= len);
                let _ = tracker.observe(&rec);
            }
        }
    }
}

/// Negative control: asserts `x < 4` when `x >= 4` so Kani proves failure
/// reporting works (`#[kani::should_panic]`).
#[kani::proof]
#[kani::should_panic]
fn route_negative_control_panics_on_impossible_invariant() {
    let x: u16 = kani::any();
    kani::assume(x >= 4);
    assert!(x < 4, "intentional negative control");
}
