use super::super::{Heap, IoBuf};
use super::IoBufs;
use crate::error::ErrorKind;
use crate::op::MAX_IOV;
use crate::state::Unsubmitted;

fn filled(byte: u8, len: usize) -> IoBuf<Heap, Unsubmitted> {
    let mut buf = IoBuf::try_heap(len).expect("buffer");
    for _ in 0..len {
        buf.put_slice(&[byte]);
    }
    buf
}

fn list(count: usize) -> IoBufs<Heap, Unsubmitted> {
    let bytes = (0..).take(count);
    IoBufs::try_from_iter(bytes.map(|byte| filled(byte, 4))).expect("list")
}

fn first_bytes(bufs: &[IoBuf<Heap, Unsubmitted>]) -> Vec<Option<u8>> {
    bufs.iter().map(|buf| buf.as_slice().first().copied()).collect()
}

#[test]
fn buffers_keep_their_order() {
    for count in 0..=MAX_IOV {
        let expected: Vec<_> = (0..).take(count).map(Some).collect();
        let bufs = list(count);
        assert_eq!((bufs.len(), first_bytes(&bufs)), (count, expected.clone()));
        let bufs: Vec<_> = bufs.into_iter().collect();
        assert_eq!(first_bytes(&bufs), expected);
    }
}

#[test]
fn a_full_list_gives_the_buffer_back() {
    let mut bufs = list(MAX_IOV);
    let (error, buf) = bufs.push(filled(99, 1)).expect_err("full");
    assert_eq!((error.kind(), buf.as_slice()), (ErrorKind::InvalidInput, &[99][..]));
    assert_eq!(bufs.len(), MAX_IOV);
    let refused = IoBufs::<Heap, Unsubmitted>::try_with_capacity(MAX_IOV + 1);
    assert_eq!(refused.expect_err("too many").kind(), ErrorKind::InvalidInput);
}

#[test]
fn a_changed_state_keeps_the_memory_of_the_list() {
    let bufs = list(3);
    let place = bufs.as_ptr().addr();
    // SAFETY: no kernel saw the buffers.
    let bufs = unsafe { bufs.submit().cancel().complete() };
    let mut bufs = bufs.reset();
    assert_eq!(
        (bufs.as_ptr().addr(), first_bytes(&bufs)),
        (place, vec![Some(0), Some(1), Some(2)])
    );
    bufs.clear();
    bufs.push(filled(7, 1)).expect("room");
    assert_eq!(bufs.as_ptr().addr(), place);
}

#[test]
fn a_total_is_shared_out_from_first_to_last() {
    for (total, shares) in [(0, [0, 0, 0]), (6, [4, 2, 0]), (12, [4, 4, 4]), (99, [4, 4, 4])] {
        // SAFETY: every byte of the buffers is initialised.
        let bufs = unsafe { list(3).submit().complete_with_total(total) };
        assert_eq!(bufs.iter().map(IoBuf::len).collect::<Vec<_>>(), shares);
    }
    // SAFETY: as above.
    let one = unsafe { IoBufs::from(filled(1, 4)).submit().complete_with_total(3) };
    assert_eq!(one.iter().map(IoBuf::len).collect::<Vec<_>>(), [3]);
}

#[test]
fn a_list_can_be_emptied_from_the_end() {
    for count in [1, 3] {
        let mut bufs = list(count);
        for left in (0..count).rev() {
            assert!(bufs.pop().is_some());
            assert_eq!(bufs.len(), left);
        }
        assert!(bufs.pop().is_none());
    }
}
