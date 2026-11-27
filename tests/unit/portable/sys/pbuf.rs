use super::*;
use crate::stream::StreamBuf;

#[test]
fn buffer_slab_validates_inputs_and_computes_disjoint_ptrs() {
    assert_eq!(BufferSlab::new(0, 64).unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(BufferSlab::new(4, 0).unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(BufferSlab::new(2, usize::MAX).unwrap_err().kind(), ErrorKind::InvalidInput);

    let slab = BufferSlab::new(4, 128).expect("valid slab");
    assert_eq!(slab.count(), 4);
    assert_eq!(slab.buf_size(), 128);
    assert_eq!(slab.total_bytes(), 512);
    assert!(slab.buf_ptr(4).is_none());
    assert!(slab.raw_buf(4).is_none());

    let mut addrs = [0_usize; 4];
    for (i, slot) in addrs.iter_mut().enumerate() {
        let id = u16::try_from(i).expect("0..4");
        let ptr = slab.buf_ptr(id).expect("in range");
        *slot = ptr.as_ptr().addr();
        // Zero-initialised on allocation.
        // SAFETY: `ptr` points to 128 zeroed bytes inside `slab`.
        assert_eq!(unsafe { ptr.as_ptr().read() }, 0);
    }
    assert!(addrs.array_windows().all(|&[low, high]| high - low == 128));
}

#[test]
fn stream_buf_pool_stages_commits_aborts_and_recycles_on_drop() {
    let pool = StreamBufPool::new(4, 64).expect("pool");
    assert_eq!(pool.capacity(), 4);
    assert_eq!(pool.buf_size(), 64);
    assert_eq!(pool.leased_count(), 0);
    assert_eq!(pool.available_count(), 4);

    // Stage two buffers concurrently.
    let (id0, raw0) = pool.stage_recv().expect("stage 0");
    let (id1, _raw1) = pool.stage_recv().expect("stage 1");
    assert_ne!(id0, id1);
    assert_eq!(pool.leased_count(), 2);
    assert_eq!(pool.available_count(), 2);
    assert!(pool.is_leased(id0));
    assert!(pool.is_leased(id1));

    // Simulate kernel writing into `raw0` via raw pointer without `&mut [u8]`.
    let payload = b"multishot-frame";
    // SAFETY: `raw0` points to a 64-byte leased buffer not read elsewhere.
    unsafe { raw0.ptr.as_ptr().copy_from_nonoverlapping(payload.as_ptr(), payload.len()) };

    // Oversized commit fails without releasing the staged buffer.
    assert_eq!(
        // SAFETY: test checks validation before reading.
        unsafe { pool.commit_staged(id0, 65) }.unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert!(pool.is_leased(id0));

    // Commit `id0` as a `StreamBuf` and abort `id1`.
    // SAFETY: simulated write completed above.
    let leased0 = unsafe { pool.commit_staged(id0, payload.len()) }.expect("commit 0");
    let stream_buf = StreamBuf::from_leased(leased0);
    assert_eq!(stream_buf.buf_id(), Some(id0));
    assert_eq!(stream_buf.len(), payload.len());
    assert!(!stream_buf.is_empty());
    assert_eq!(stream_buf.as_slice(), payload);

    pool.abort_staged(id1).expect("abort 1");
    assert!(!pool.is_leased(id1));
    assert_eq!(pool.leased_count(), 1);

    // Stage the remaining three buffers; 4th staging succeeds, 5th hits `Busy`.
    let (a, _) = pool.stage_recv().expect("a");
    let (b, _) = pool.stage_recv().expect("b");
    let (c, _) = pool.stage_recv().expect("c");
    assert_eq!(pool.stage_recv().unwrap_err().kind(), ErrorKind::Busy);

    // Dropping `stream_buf` automatically returns `id0` to the pool.
    drop(stream_buf);
    assert!(!pool.is_leased(id0));
    assert_eq!(pool.available_count(), 1);
    let (reacquired, _) = pool.stage_recv().expect("reacquired");
    assert_eq!(reacquired, id0);

    pool.abort_staged(a).expect("abort a");
    pool.abort_staged(b).expect("abort b");
    pool.abort_staged(c).expect("abort c");
    pool.abort_staged(reacquired).expect("abort reacquired");
    assert_eq!(pool.leased_count(), 0);
    assert_eq!(pool.available_count(), 4);

    // Also cover direct `checkout` path.
    // SAFETY: exclusive test access to unleased buffer 3.
    let direct = StreamBuf::from_leased(unsafe { pool.checkout(3, 0) }.expect("checkout 3"));
    assert!(pool.is_leased(3));
    assert!(direct.is_empty());
    drop(direct);
    assert!(!pool.is_leased(3));
}

#[test]
fn stream_buf_pool_rejects_invalid_capacity() {
    assert_eq!(StreamBufPool::new(0, 64).unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(StreamBufPool::new(3, 64).unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(StreamBufPool::new(4, 0).unwrap_err().kind(), ErrorKind::InvalidInput);
}

#[test]
fn empty_message_holds_no_buffer_and_drops_without_touching_a_pool() {
    let pool = StreamBufPool::new(4, 64).expect("pool");
    let empty = StreamBuf::from_leased(LeasedBuf::empty());
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.as_slice(), b"");
    assert_eq!(empty.buf_id(), None);
    drop(empty);
    // Negative control: the pool's books are untouched.
    assert_eq!(pool.available_count(), 4);
    assert_eq!(pool.leased_count(), 0);
}

#[cfg(all(target_os = "linux", not(miri)))]
#[expect(clippy::disallowed_types, reason = "kernel io_uring ring head/tail atomics in tests")]
#[path = "../../../kernel/linux/sys/pbuf.rs"]
mod linux_ring_tests;

#[cfg(target_os = "linux")]
#[path = "../../linux/sys/pbuf.rs"]
mod linux_layout;
