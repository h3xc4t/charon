use super::*;
use crate::net::J1939Pgn;
use crate::quic::AddressValidation;

fn wire() -> InterfaceIndex {
    InterfaceIndex::new(3).expect("index")
}

fn id(raw: u16) -> CanId {
    CanId::standard(raw).expect("identifier")
}

/// Both ends of a link in each format.
fn links() -> [(CanLink, CanLink); 3] {
    let (a, b) = (id(0x321), id(0x123));
    let brs = CanFdFlags::BRS;
    [
        (CanLink::classic(wire(), a, b), CanLink::classic(wire(), b, a)),
        (CanLink::fd(wire(), a, b, brs), CanLink::fd(wire(), b, a, brs)),
        (CanLink::xl(wire(), a, b, 0xc0, 7), CanLink::xl(wire(), b, a, 0xc0, 7)),
    ]
    .map(|(a, b)| (a.expect("link"), b.expect("peer link")))
}

fn encode(link: &CanLink, fragment: &DecodedSegment<'_>) -> Result<Vec<u8>, Error> {
    let mut out = [0; CanXlFrame::HEADER_LEN + PACKET_LIMIT];
    let len = link.encode(fragment, &mut out)?;
    Ok(out.get(..len).expect("length").to_vec())
}

#[test]
fn links_need_distinct_identifiers_and_xl_needs_standard_ones() {
    let long = CanId::extended(0x321).expect("extended");
    assert!(CanLink::classic(wire(), id(1), id(1)).is_err());
    assert!(CanLink::classic(wire(), id(0x321), long).is_ok(), "widths are distinct identifiers");
    assert!(CanLink::xl(wire(), id(1), long, 0, 0).is_err());
    assert!(CanLink::xl(wire(), long, id(1), 0, 0).is_err());
    assert!(CanLink::xl(wire(), id(1), id(1), 0, 0).is_err());
}

/// Every payload length up to a full packet survives each format, and FD
/// frames only have lengths a controller can send.
#[test]
fn packets_of_every_length_cross_each_format() {
    let packet: Vec<u8> =
        (0..PACKET_LIMIT).map(|at| u8::try_from(at % 251 + 1).expect("byte")).collect();
    for (tx, rx) in links() {
        for total in 1..=PACKET_LIMIT {
            let packet = packet.get(..total).expect("packet");
            assert_eq!(cross(&tx, &rx, packet), packet);
        }
    }
}

/// `packet` as `rx` gets it from `tx`.
fn cross(tx: &CanLink, rx: &CanLink, packet: &[u8]) -> Vec<u8> {
    let mut rebuilt = Vec::new();
    for payload in packet.chunks(tx.payload()) {
        let fragment = DecodedSegment {
            id: 0xffff_fc05,
            offset: u16::try_from(rebuilt.len()).expect("offset"),
            total: u16::try_from(packet.len()).expect("total"),
            payload,
        };
        let frame = encode(tx, &fragment).expect("encode");
        assert!(tx.decode(&frame).is_err(), "an echo carries the wrong identifier");
        let got = match rx.decode(&frame).expect("decode") {
            Received::Packet(whole) => whole,
            Received::Fragment(got) => {
                assert_eq!(got, DecodedSegment { id: 5, ..fragment });
                let len = CanFrame::decode(&frame).expect("frame").data().len();
                assert!(len <= 8 || [12, 16, 20, 24, 32, 48, 64].contains(&len));
                got.payload
            }
        };
        rebuilt.extend_from_slice(got);
    }
    rebuilt
}

#[test]
fn fragments_that_do_not_fit_the_grid_are_refused() {
    for (link, _) in &links()[..2] {
        let unit = link.payload();
        let bytes = [7; PACKET_LIMIT + 1];
        for (offset, total, len) in
            [(1, 100, unit), (0, 100, unit - 1), (0, 0, 0), (0, 1201, unit), (0, 100, 101)]
        {
            let payload = bytes.get(..len).expect("payload");
            assert!(encode(link, &DecodedSegment { id: 0, offset, total, payload }).is_err());
        }
    }
}

#[test]
fn payloads_outside_the_format_are_refused() {
    let classic = links()[0].1;
    let fd = links()[1].1;
    let word =
        |version: u32, last: u32, index: u32| ((version << 30) | (last << 9) | index).to_be_bytes();
    let ok = [word(1, 2, 0).as_slice(), &[1, 2, 3]].concat();
    assert_eq!(classic.fragment(&ok).expect("three bytes").payload, &[1, 2, 3]);
    let refused = [
        Vec::new(),
        word(1, 0, 0)[..3].to_vec(),
        word(1, 0, 0).to_vec(),                                // no payload
        [word(0, 2, 0).as_slice(), &[1, 2, 3]].concat(),       // version
        [word(2, 2, 0).as_slice(), &[1, 2, 3]].concat(),       // version
        [word(1, 2, 0).as_slice(), &[1, 2]].concat(),          // short
        [word(1, 2, 0).as_slice(), &[1, 2, 3, 0]].concat(),    // long
        [word(1, 2, 1).as_slice(), &[1]].concat(),             // past the end
        [word(1, 1200, 0).as_slice(), &[1, 2, 3, 4]].concat(), // record too long
    ];
    for payload in refused {
        assert!(classic.fragment(&payload).is_err(), "{payload:?}");
    }
    let mut padded = [word(1, 4, 0).as_slice(), &[1, 2, 3, 4, 5, 0, 0, 0]].concat();
    assert_eq!(fd.fragment(&padded).expect("padded").payload, &[1, 2, 3, 4, 5]);
    *padded.last_mut().expect("padding") = 1;
    assert!(fd.fragment(&padded).is_err(), "nonzero padding");
}

/// Remote and error frames, other identifiers, formats, service data unit
/// types, acceptance fields and flags never reach reassembly.
#[test]
fn frames_from_elsewhere_are_refused() {
    let fragment = DecodedSegment { id: 0, offset: 0, total: 3, payload: &[1, 2, 3] };
    let links = links();
    for (at, (tx, _)) in links.iter().enumerate() {
        let frame = encode(tx, &fragment).expect("frame");
        for (other, (_, rx)) in links.iter().enumerate() {
            assert_eq!(rx.decode(&frame).is_ok(), at == other);
        }
        assert!(links[at].1.decode(frame.get(1..).expect("tail")).is_err());
    }
    let classic = encode(&links[0].0, &fragment).expect("frame");
    let raw = u32::from_ne_bytes(*classic.first_chunk().expect("identifier"));
    for flag in [0x2000_0000_u32, 0x4000_0000, 0x8000_0000] {
        let mut frame = classic.clone();
        frame.get_mut(..4).expect("identifier").copy_from_slice(&(raw | flag).to_ne_bytes());
        assert!(links[0].1.decode(&frame).is_err());
    }
    let (_, rx) = links[2];
    let accepts = |priority, sdt, acceptance, flags| {
        let mut frame = CanXlFrame::new(priority, sdt, acceptance, &[1]).expect("frame");
        frame.flags = flags;
        rx.decode(frame.encode_into(&mut [0; 13]).expect("room")).is_ok()
    };
    let plain = CanXlFlags::default();
    assert!(accepts(0x321, 0xc0, 7, plain));
    assert!(!accepts(0x322, 0xc0, 7, plain));
    assert!(!accepts(0x321, 0xc1, 7, plain));
    assert!(!accepts(0x321, 0xc0, 8, plain));
    assert!(!accepts(0x321, 0xc0, 7, CanXlFlags::SEC));
    assert!(!accepts(0x321, 0xc0, 7, CanXlFlags::RRS));
    let long = CanXlFrame::new(0x321, 0xc0, 7, &[1; PACKET_LIMIT + 1]).expect("valid XL frame");
    assert!(rx.decode(long.encode_into(&mut [0; 2060]).expect("room")).is_err());
}

#[test]
fn j1939_accepts_only_distinct_unicast_nodes_and_free_groups() {
    let node = |interface, name, pgn, address| {
        CanAddress::j1939(
            InterfaceIndex::new(interface),
            name,
            J1939Pgn::new(pgn).expect("PGN"),
            address,
        )
    };
    let local = node(3, 0, 0, 0x80);
    let pair = |peer| j1939_pair(local, peer);
    assert!(pair(node(3, 0, 0xef00, 0x81)));
    assert!(pair(node(3, 9, 0x1ef00, 0xff)), "a NAME needs no address");
    assert!(!pair(node(3, 0, 0xef00, 0x80)), "the socket itself");
    assert!(!pair(node(4, 0, 0xef00, 0x81)), "another interface");
    assert!(!pair(node(0, 0, 0xef00, 0x81)), "any interface");
    for address in [0xfe, 0xff] {
        assert!(!pair(node(3, 0, 0xef00, address)));
        assert!(!j1939_pair(node(3, 0, 0, address), node(3, 0, 0xef00, 0x81)));
    }
    for pgn in [0xef01, 0xf000, 0xfeca, 0xea00, 0xeb00, 0xec00, 0xee00, 0xe800, 0xc700, 0xc800] {
        assert!(!pair(node(3, 0, pgn, 0x81)), "{pgn:#x}");
    }
    assert!(!pair(CanAddress::j1939(InterfaceIndex::new(3), 0, J1939Pgn::ANY, 0x81)));
    assert!(!pair(CanAddress::raw(InterfaceIndex::new(3))));
}

#[test]
fn a_zero_lifetime_returns_the_carrier() {
    let link = links()[0].0;
    let carrier =
        Carrier::new(link, None, core::num::NonZeroUsize::MIN, AddressValidation::Handshake)
            .expect("carrier");
    let carrier = Records::can(carrier, Duration::ZERO).expect_err("zero lifetime");
    assert_eq!(carrier.peer(), &link);
}

#[test]
fn a_kernel_without_the_format_is_unsupported() {
    let missing = missing_option(Error::from(rustix::io::Errno::NOPROTOOPT));
    assert_eq!(missing.kind(), ErrorKind::Unsupported);
    let other = Error::from(rustix::io::Errno::NODEV);
    assert_eq!(missing_option(other), other);
}
