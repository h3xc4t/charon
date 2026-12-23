use super::*;

/// Any state a decoder can be in, whatever the line delivered before.
fn any_decoder() -> LineDecoder {
    let state = match kani::any::<u8>() {
        0 => State::Skip,
        1 => State::Start,
        _ => State::Run { left: kani::any(), zero: kani::any() },
    };
    let len = kani::any_where(|len| *len <= PACKET_LIMIT);
    LineDecoder { packet: [0; PACKET_LIMIT], len, state }
}

fn at_start(decoder: &LineDecoder) -> bool {
    matches!(decoder.state, State::Start) && decoder.len == 0
}

/// No byte in any state overruns the packet, only a zero ends one, and after a zero
/// the decoder is where a fresh frame needs it, so noise never outlives a frame.
#[kani::proof]
fn a_zero_byte_ends_any_damage() {
    let mut decoder = any_decoder();
    let byte = kani::any();
    let found = decoder.take(byte);
    assert!(decoder.len <= PACKET_LIMIT);
    assert!(found.is_none_or(|len| byte == 0 && (1..=PACKET_LIMIT).contains(&len)));
    assert!(byte != 0 || at_start(&decoder));
}

/// Negative control: another byte does not.
#[kani::proof]
#[kani::should_panic]
fn another_byte_does_not() {
    let mut decoder = any_decoder();
    decoder.take(kani::any());
    assert!(at_start(&decoder));
}
