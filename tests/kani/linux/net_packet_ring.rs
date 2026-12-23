use super::*;

/// Whatever a header says, the frame it describes lies inside its block and after
/// the header.
#[kani::proof]
fn placed_frames_stay_inside_their_block() {
    let (start, link, len, block) = kani::any::<(usize, u16, u32, usize)>();
    if let Some(range) = place(start, link, len, block) {
        assert!(range.start <= range.end && range.end <= block);
        assert!(range.start - start >= HEADER);
        assert_eq!(range.len(), usize_from(len));
    }
}

/// Negative control: a frame need not start inside a block that holds its header.
#[kani::proof]
#[kani::should_panic]
fn a_header_alone_does_not_bound_its_frame() {
    let (start, link, len, block) = kani::any::<(usize, u16, u32, usize)>();
    kani::assume(fits(start, HEADER, block));
    assert!(place(start, link, len, block).is_some());
}

/// Walking a block always moves on, so it ends.
#[kani::proof]
fn the_walk_never_turns_back() {
    let (offset, step) = kani::any();
    assert!(follow(offset, step).is_none_or(|next| next > offset));
}
