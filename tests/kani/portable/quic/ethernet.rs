//! An accepted frame is for this link, and its packet is the one it names.

use super::*;

/// Longer than padding can explain.
const FRAME: usize = MAX_PADDED + 2;

#[kani::proof]
#[kani::unwind(8)]
fn accepted_frames_belong_to_the_link() {
    let vlan: Option<NonZeroU16> = kani::any();
    let Ok(link) = EthernetLink::new(kani::any(), kani::any(), vlan) else { return };
    let input: [u8; FRAME] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= FRAME);
    let frame = input.split_at(len).0;
    let control: Option<u16> = kani::any();
    let Ok(packet) = link.decode_with(control, frame) else { return };
    assert!(frame[..6] == link.local && frame[6..12] == link.peer);
    let inline = control.is_none() && frame[12..14] == [0x81, 0];
    let control =
        if inline { u16::from_be_bytes([frame[14], frame[15]]) } else { control.unwrap_or(0) };
    assert!(control & 0xfff == vlan.map_or(0, NonZeroU16::get));
    let head = if inline { 16 } else { 12 };
    assert!(frame[head..head + 4] == [0x88, 0xb5, 0x43, 1]);
    let named = usize::from(u16::from_be_bytes([frame[head + 4], frame[head + 5]]));
    assert!(packet.len() == named && named != 0);
    assert!(packet.as_ptr() == frame[head + 6..].as_ptr());
    assert!(head + 6 + named == len || (head + 6 + named < len && len <= MAX_PADDED));
}

/// Negative control: a short frame can be padded, so its packet does not
/// always reach its end.
#[kani::proof]
#[kani::unwind(8)]
#[kani::should_panic]
fn negative_control_frames_are_never_padded() {
    let link = EthernetLink { local: [2; 6], peer: [4; 6], vlan: None };
    let input: [u8; 20] = kani::any();
    let Ok(packet) = link.decode(&input) else { return };
    assert!(packet.len() == 2);
}
