use super::*;

#[test]
fn frames_outside_their_block_are_refused() {
    let header = u16::try_from(HEADER).expect("header");
    assert_eq!(place(48, 80, 60, 4096), Some(128..188));
    assert_eq!(place(48, 80, 3968, 4096), Some(128..4096));
    assert_eq!(place(48, 80, 3969, 4096), None, "past the end");
    assert_eq!(place(48, header - 1, 60, 4096), None, "over the header");
    assert_eq!(place(usize::MAX, 80, 60, 4096), None);
    assert_eq!(place(48, 80, u32::MAX, 4096), None);
    assert_eq!(place(48, 80, 0, 4096), Some(128..128));
}

#[test]
fn the_next_header_lies_further_on() {
    assert_eq!(follow(48, 0), None);
    assert_eq!(follow(48, 144), Some(192));
    assert_eq!(follow(u32::MAX, 1), None);
}
