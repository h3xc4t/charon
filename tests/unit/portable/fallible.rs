use super::*;
use crate::error::ErrorKind;

/// Each helper reserves exactly what it is asked for, fills in order and
/// reports an impossible size as `OutOfMemory` instead of aborting.
#[test]
fn helpers_reserve_fill_and_refuse() {
    let v = vec::<u32>(7).unwrap();
    assert!(v.is_empty() && v.capacity() == 7);
    assert!(deque::<u32>(5).unwrap().capacity() >= 5);
    assert_eq!(&*boxed_slice(4, |i| i * 2).unwrap(), &[0, 2, 4, 6]);
    assert_eq!(*boxed_array::<u8, 3>(|i| u8::try_from(i).unwrap()).unwrap(), [0, 1, 2]);
    assert_eq!(*boxed(41_u64).unwrap(), 41);
    assert_eq!(to_vec(&[1, 2, 3]).unwrap(), [1, 2, 3]);
    assert_eq!(vec::<u64>(usize::MAX).unwrap_err().kind(), ErrorKind::OutOfMemory);
    assert_eq!(deque::<u64>(usize::MAX).unwrap_err().kind(), ErrorKind::OutOfMemory);
}

/// A boxed value drops exactly once, zero-sized values box without an
/// allocation, and an uninitialised slot keeps the caller's value until
/// written.
#[test]
fn boxes_own_their_value() {
    use alloc::rc::Rc;
    let shared = Rc::new(());
    let held = boxed(Rc::clone(&shared)).unwrap();
    assert_eq!(Rc::strong_count(&shared), 2);
    drop(held);
    assert_eq!(Rc::strong_count(&shared), 1);
    let unit: Box<()> = boxed(()).unwrap();
    assert_eq!(*unit, ());
    let slot = uninit_box::<[u8; 64]>().unwrap();
    assert_eq!(*Box::write(slot, [9; 64]), [9; 64]);
}
