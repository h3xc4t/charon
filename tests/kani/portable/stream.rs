use super::*;

const KANI_CAP: u16 = 4;
const KANI_STEPS: usize = 6;

fn check_book_invariants(
    book: &PbufBook,
    ghost_leased: &[bool; 4],
    ghost_leased_count: u16,
    ghost_tail: u16,
) {
    assert_eq!(book.capacity(), KANI_CAP);
    assert_eq!(book.leased_count(), ghost_leased_count);
    assert_eq!(book.available_count(), KANI_CAP - ghost_leased_count);
    assert_eq!(book.ring_tail(), ghost_tail);
    assert_eq!(book.free_len, KANI_CAP - ghost_leased_count);

    for (i, &expected) in ghost_leased.iter().enumerate() {
        let id = u16::try_from(i).unwrap_or(u16::MAX);
        assert_eq!(book.is_leased(id), expected);
        if expected {
            assert_eq!(book.free_pos[i], PbufBook::NOT_IN_FREE);
        } else {
            let pos = book.free_pos[i];
            assert!(pos < KANI_CAP);
            assert_eq!(book.free_queue[usize::from(pos)], id);
        }
    }

    // Every active slot in the circular free queue holds a distinct unleased ID.
    let mut seen = [false; 4];
    for offset in 0..usize::from(book.free_len) {
        let q_idx = usize::from(
            book.free_head.wrapping_add(u16::try_from(offset).unwrap_or(0)) & book.mask,
        );
        let id = book.free_queue[q_idx];
        assert!(id < KANI_CAP);
        let id_usize = usize::from(id);
        assert!(!ghost_leased[id_usize]);
        assert!(!seen[id_usize]);
        seen[id_usize] = true;
        assert_eq!(usize::from(book.free_pos[id_usize]), q_idx);
    }
}

/// Any sequence of `acquire`, `acquire_next`, and `release` over a ring of
/// 4 buffers never double-leases a live buffer, never double-frees an
/// unleased buffer, keeps the software free queue consistent, and wraps
/// `ring_tail` / `ring_slot` cleanly across `u16::MAX -> 0`.
///
/// Bounded to `KANI_CAP = 4` and `KANI_STEPS = 6` to keep CBMC unrolling
/// tractable while covering saturation, wraparound, and out-of-order
/// release.
#[kani::proof]
#[kani::unwind(8)]
fn pbuf_book_never_double_leases_or_overwrites() {
    let mut book = PbufBook::new(KANI_CAP).unwrap_or_else(|_| unreachable!());
    // Seed any starting `u16` tail so wraparound (`u16::MAX -> 0`) is explored.
    let mut ghost_tail: u16 = kani::any();
    book.ring_tail = ghost_tail;

    let mut ghost_leased = [false; 4];
    let mut ghost_count: u16 = 0;

    for _ in 0..KANI_STEPS {
        let op: u8 = kani::any();
        kani::assume(op < 3);

        if op == 0 {
            let id: u16 = kani::any();
            // Includes `id == KANI_CAP` to prove out-of-range rejection.
            kani::assume(id <= KANI_CAP);
            let res = book.acquire(id);
            if id >= KANI_CAP {
                assert_eq!(res, Err(PbufError::OutOfRange));
            } else if ghost_leased[usize::from(id)] {
                assert_eq!(res, Err(PbufError::AlreadyLeased));
            } else {
                assert_eq!(res, Ok(()));
                ghost_leased[usize::from(id)] = true;
                ghost_count += 1;
            }
        } else if op == 1 {
            let res = book.acquire_next();
            if ghost_count == KANI_CAP {
                assert_eq!(res, None);
            } else {
                let Some(id) = res else {
                    panic!("free buffer must exist");
                };
                assert!(id < KANI_CAP);
                assert!(!ghost_leased[usize::from(id)]);
                ghost_leased[usize::from(id)] = true;
                ghost_count += 1;
            }
        } else {
            let id: u16 = kani::any();
            kani::assume(id <= KANI_CAP);
            let res = book.release_slot(id);
            if id >= KANI_CAP {
                assert_eq!(res, Err(PbufError::OutOfRange));
            } else if !ghost_leased[usize::from(id)] {
                assert_eq!(res, Err(PbufError::NotLeased));
            } else {
                let expected_slot = ghost_tail & (KANI_CAP - 1);
                let expected_tail = ghost_tail.wrapping_add(1);
                assert_eq!(res, Ok((expected_slot, expected_tail)));
                ghost_tail = expected_tail;
                ghost_leased[usize::from(id)] = false;
                ghost_count -= 1;
            }
        }

        check_book_invariants(&book, &ghost_leased, ghost_count, ghost_tail);
    }
}

/// For every `(single_shot, reserve, cq_entries)` triple in `u32`,
/// `stream_cq_headroom` succeeds if and only if the exact `u64` sum
/// `single_shot * 3 + reserve + 2` fits within `cq_entries`, preserving
/// the 3-CQE-per-op `SendZeroCopy` budget plus 2 wakeup entries.
#[kani::proof]
fn stream_cq_headroom_preserves_single_shot_budget() {
    let single_shot: u32 = kani::any();
    let reserve: u32 = kani::any();
    let cq_entries: u32 = kani::any();

    let exact_needed = u64::from(single_shot) * 3 + u64::from(reserve) + 2;
    match stream_cq_headroom(single_shot, reserve, cq_entries) {
        Some(rem) => {
            assert!(exact_needed <= u64::from(cq_entries));
            assert_eq!(exact_needed + u64::from(rem), u64::from(cq_entries));
            assert!(u64::from(single_shot) * 3 + 2 <= u64::from(cq_entries));
        }
        None => {
            assert!(exact_needed > u64::from(cq_entries));
        }
    }

    if cq_entries >= CQ_WAKEUP_HEADROOM && reserve <= cq_entries - CQ_WAKEUP_HEADROOM {
        let cap = max_single_shot_with_reserve(cq_entries, reserve);
        assert!(stream_cq_headroom(cap, reserve, cq_entries).is_some());
        if let Some(next) = cap.checked_add(1) {
            assert!(stream_cq_headroom(next, reserve, cq_entries).is_none());
        }
    }
}
