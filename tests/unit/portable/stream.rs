use super::*;
use crate::sys::pbuf::StreamBufPool;

#[test]
fn pbuf_book_validates_capacity() {
    for bad in [0, 3, 5, 6, 7, 1000, 32_769, u16::MAX] {
        assert_eq!(PbufBook::new(bad).unwrap_err(), PbufError::InvalidCapacity);
    }
    for good in [1, 2, 4, 8, 256, 32_768] {
        let book = PbufBook::new(good).expect("power of two capacity");
        assert_eq!(book.capacity(), good);
        assert_eq!(book.mask(), good.saturating_sub(1));
        assert_eq!(book.leased_count(), 0);
        assert_eq!(book.available_count(), good);
        assert_eq!(book.ring_tail(), good);
    }
}

#[test]
fn pbuf_book_acquire_release_and_reject_double_ops() {
    let mut book = PbufBook::new(4).expect("book");
    assert_eq!(book.acquire(4).unwrap_err(), PbufError::OutOfRange);
    assert_eq!(book.release(4).unwrap_err(), PbufError::OutOfRange);
    assert!(!book.is_leased(4));
    assert_eq!(book.release(0).unwrap_err(), PbufError::NotLeased);

    // Out-of-order acquire keeps state consistent with `acquire_next`.
    book.acquire(2).expect("acquire 2");
    assert!(book.is_leased(2));
    assert_eq!(book.leased_count(), 1);
    assert_eq!(book.available_count(), 3);
    assert_eq!(book.acquire(2).unwrap_err(), PbufError::AlreadyLeased);

    let a = book.acquire_next().expect("a");
    let b = book.acquire_next().expect("b");
    let c = book.acquire_next().expect("c");
    assert_ne!(a, 2);
    assert_ne!(b, 2);
    assert_ne!(c, 2);
    assert_ne!(a, b);
    assert_ne!(b, c);
    assert_ne!(a, c);
    assert_eq!(book.acquire_next(), None);
    assert_eq!(book.leased_count(), 4);
    assert_eq!(book.available_count(), 0);

    // Release 2, ensure double-release fails without bumping `ring_tail`.
    let tail_before = book.ring_tail();
    assert_eq!(book.release(2).expect("release 2"), tail_before.wrapping_add(1));
    assert!(!book.is_leased(2));
    assert_eq!(book.release(2).unwrap_err(), PbufError::NotLeased);
    assert_eq!(book.ring_tail(), tail_before.wrapping_add(1));

    // Re-acquiring via `acquire_next` yields 2.
    assert_eq!(book.acquire_next(), Some(2));
    for id in [a, b, c, 2] {
        book.release(id).expect("release");
    }
    assert_eq!(book.leased_count(), 0);
    assert_eq!(book.available_count(), 4);
}

#[test]
fn pbuf_book_ring_tail_wraps_u16_max_to_zero() {
    let mut book = PbufBook::new(4).expect("book");
    // Initial ring_tail == 4; outside Miri run all 65_531 cycles to reach
    // u16::MAX, and under Miri fast-forward the tail counter after cycling.
    #[cfg(not(miri))]
    for _ in 0..65_531 {
        let id = book.acquire_next().expect("free");
        book.release(id).expect("release");
    }
    #[cfg(miri)]
    {
        for _ in 0..8 {
            let id = book.acquire_next().expect("free");
            book.release(id).expect("release");
        }
        book.ring_tail = u16::MAX;
    }
    assert_eq!(book.ring_tail(), u16::MAX);

    let id = book.acquire_next().expect("free at max");
    let (slot, new_tail) = book.release_slot(id).expect("wrap release");
    assert_eq!(slot, 3);
    assert_eq!(new_tail, 0);
    assert_eq!(book.ring_tail(), 0);

    let id2 = book.acquire_next().expect("free after wrap");
    let (slot2, new_tail2) = book.release_slot(id2).expect("post-wrap release");
    assert_eq!(slot2, 0);
    assert_eq!(new_tail2, 1);
    assert_eq!(book.ring_tail(), 1);
}

#[test]
fn stream_ticket_and_event_semantics() {
    let ticket = StreamTicket::<'_, StreamRunning>::new(u24::new(7), 42, StreamKind::Recv);
    assert_eq!(ticket.kind(), StreamKind::Recv);
    assert_eq!(ticket.slot(), 7);
    assert_eq!(ticket.generation(), 42);

    let pool = StreamBufPool::new(2, 32).expect("pool");
    let (bid, _raw) = pool.stage_recv().expect("stage");
    let leased = pool.commit_test_bytes(bid, b"ping").expect("commit");
    let sbuf = StreamBuf::from_leased(leased);
    assert_eq!(sbuf.as_ref(), b"ping");

    let mid = StreamEvent::next(ticket.id(), StreamItem::Recv(sbuf));
    assert_eq!(mid.id, ticket.id());
    assert!(mid.more);
    assert!(!mid.is_terminal());
    assert_eq!(mid.terminal, None);
    // Dropping `mid` drops `StreamBuf`, recycling `bid` back into `pool`.
    assert_eq!(pool.leased_count(), 1);
    drop(mid);
    assert_eq!(pool.leased_count(), 0);

    let canceling = ticket.into_canceling();
    let end: StreamEvent<'_, '_> =
        StreamEvent::ended(canceling.id(), TerminalOutcome::Completed(0));
    assert_eq!(end.id, canceling.id());
    assert!(!end.more);
    assert!(end.is_terminal());
    assert_eq!(end.terminal, Some(TerminalOutcome::Completed(0)));
    core::assert_matches!(end.item, StreamItem::Ended);

    // Also cover `StreamEvent::finish` delivering a final buffer when `!more`.
    let (bid2, _raw2) = pool.stage_recv().expect("stage 2");
    let leased2 = pool.commit_test_bytes(bid2, b"last").expect("commit 2");
    let final_event = StreamEvent::finish(
        canceling.id(),
        StreamItem::Recv(StreamBuf::from_leased(leased2)),
        TerminalOutcome::Completed(4),
    );
    assert!(final_event.is_terminal());
    assert_eq!(final_event.terminal, Some(TerminalOutcome::Completed(4)));
    assert_eq!(pool.leased_count(), 1);
    drop(final_event);
    assert_eq!(pool.leased_count(), 0);
}

#[test]
fn stream_cq_headroom_edge_cases() {
    assert_eq!(stream_cq_headroom(0, 0, 0), None);
    assert_eq!(stream_cq_headroom(0, 0, 1), None);
    assert_eq!(stream_cq_headroom(0, 0, 2), Some(0));
    assert_eq!(stream_cq_headroom(1, 0, 4), None);
    assert_eq!(stream_cq_headroom(1, 0, 5), Some(0));
    assert_eq!(stream_cq_headroom(10, 16, 100), Some(52));
    assert_eq!(stream_cq_headroom(10, 68, 100), Some(0));
    assert_eq!(stream_cq_headroom(10, 69, 100), None);

    // Overflow safety around `u32::MAX`.
    assert_eq!(stream_cq_headroom(u32::MAX, 0, u32::MAX), None);
    assert_eq!(stream_cq_headroom(u32::MAX / 3, u32::MAX, u32::MAX), None);
    assert_eq!(stream_cq_headroom(0, u32::MAX, u32::MAX), None);
    assert_eq!(stream_cq_headroom(0, u32::MAX - 2, u32::MAX), Some(0));

    assert_eq!(max_single_shot_with_reserve(100, 16), 27);
    assert!(stream_cq_headroom(27, 16, 100).is_some());
    assert_eq!(stream_cq_headroom(28, 16, 100), None);
}
