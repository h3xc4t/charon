use super::*;
use alloc::borrow::Cow;

/// A header reads back from aligned and odd offsets, ignores what follows
/// it and refuses every shorter prefix.
#[repr(C, align(8))]
struct Storage([u8; 64]);

#[test]
fn header_round_trips_at_any_offset_and_refuses_short_input() {
    let size = size_of::<Header>();
    let header = Header::new(size + 4, 6, 7).expect("length fits");
    let mut storage = Storage([0xA5; 64]);
    for offset in 0..align_of::<Header>() * 2 {
        let bytes = &mut storage.0[offset..];
        header.write(bytes).expect("room for a header");
        let read = Header::read(&bytes[..size + 3]).expect("complete header");
        assert_eq!((read.len(), read.level, read.kind), (size + 4, 6, 7));
        assert_eq!(matches!(read, Cow::Borrowed(_)), offset % align_of::<Header>() == 0);
        for end in 0..size {
            assert!(Header::read(&bytes[..end]).is_none(), "prefix of {end} bytes");
        }
    }
    assert!(header.write(&mut [0; 3]).is_none());
}

/// The BSDs and macOS hold the length in a `socklen_t`.
#[cfg(not(any(windows, target_os = "linux")))]
#[test]
fn header_refuses_a_length_its_field_cannot_hold() {
    let too_long = usize::try_from(u64::from(u32::MAX) + 1).expect("64-bit target");
    assert!(Header::new(too_long, 0, 0).is_none());
}
