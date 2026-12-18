use super::*;
use crate::buf::{Heap, IoBuf};

/// A copy many chunks long, split unevenly, lands byte for byte,
/// and a split past its length is refused.
#[test]
fn a_split_copy_lands_whole() {
    let len = CHUNK * 3 + 7;
    let bytes: Vec<u8> = (0..len).map(|i| (i % 251).to_le_bytes()[0]).collect();
    let mut from = IoBuf::try_heap(bytes.len()).expect("heap");
    from.fill_from(&bytes);
    let to = IoBuf::try_heap(bytes.len()).expect("heap");
    let copy = MemCopy::new(&from, &to, len).expect("valid");
    assert!(copy.split(len + 1).is_none());
    let (head, tail) = copy.split(5).expect("within");
    assert_eq!((head.len(), tail.len()), (5, len - 5));
    run_parallel(copy);
    let mut to = to;
    // SAFETY: `run_parallel(copy)` wrote all `bytes.len()` bytes into `to`.
    unsafe { to.assume_init_to(bytes.len()) };
    to.set_len(bytes.len());
    assert_eq!(to.as_slice(), bytes.as_slice());
}
