use super::*;

/// Payload bytes the solver explores. Longer ones take the same path.
const PAYLOAD: usize = 4;

fn link(fd: bool) -> CanLink {
    let id = |raw| CanId::standard(raw).expect("identifier");
    let format = if fd { Format::Fd(CanFdFlags::default()) } else { Format::Classic };
    let interface = InterfaceIndex::new(1).expect("index");
    CanLink { interface, tx: id(1), rx: id(2), format }
}

/// Every accepted payload has a canonical header: encoding what it decodes
/// to gives the header back, and the range lies in the record.
#[kani::proof]
#[kani::unwind(10)]
fn accepted_fragments_are_canonical_and_in_range() {
    let link = link(kani::any());
    let input: [u8; HEADER_LEN + PAYLOAD] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= input.len());
    let input = input.split_at(len).0;
    let Ok(fragment) = link.fragment(input) else { return };
    assert!(fragment.id <= ID_MASK);
    assert!(!fragment.payload.is_empty() && usize::from(fragment.total) <= PACKET_LIMIT);
    assert!(usize::from(fragment.offset) + fragment.payload.len() <= usize::from(fragment.total));
    let header = link.header(&fragment).expect("decoded fragments re-encode");
    assert_eq!(input.first_chunk(), Some(&header.to_be_bytes()));
}

/// The padded length holds the bytes, is one a controller can send and is
/// the smallest such length.
#[kani::proof]
fn padding_picks_the_next_controller_length() {
    let used: usize = kani::any();
    kani::assume(used <= 64);
    let sendable = |len: usize| len <= 8 || matches!(len, 12 | 16 | 20 | 24 | 32 | 48 | 64);
    let len = padded(used);
    assert!(len >= used && sendable(len));
    let shorter: usize = kani::any();
    assert!(!(used <= shorter && shorter < len && sendable(shorter)));
}
