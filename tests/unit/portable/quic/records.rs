use super::*;

const TTL: Duration = Duration::from_secs(1);

fn segment(id: u32, offset: usize, total: usize, payload: &[u8]) -> Segment {
    let offset = u16::try_from(offset).expect("fixture offset");
    let total = u16::try_from(total).expect("fixture total");
    Segment::new(id, offset, total, payload).expect("valid segment")
}

fn push(
    reassembler: &mut Reassembler,
    now: Instant,
    encoded: &Segment,
) -> Result<Option<Reassembled>, Error> {
    let decoded = Segment::decode(encoded.as_bytes()).expect("valid encoding");
    reassembler.push(now, &decoded)
}

fn kind(result: Result<Option<Reassembled>, Error>) -> ErrorKind {
    result.expect_err("refused").kind()
}

/// Record bytes that differ per position, so misplaced fragments show.
fn record(len: usize) -> Vec<u8> {
    (0..len).map(|index| u8::try_from(index % 251).expect("byte")).collect()
}

#[test]
fn segment_round_trips_versioned_payload() {
    let encoded = segment(7, 64, 128, &[0xa5; 64]);
    let bytes = encoded.as_bytes();
    assert_eq!(bytes.len(), SEGMENT_HEADER_LEN + 64);
    assert_eq!(bytes.get(..4), Some(&[0x43, 1, 0, 0][..]));
    let decoded = Segment::decode(bytes).expect("valid encoded segment");
    assert_eq!(decoded, DecodedSegment { id: 7, offset: 64, total: 128, payload: &[0xa5; 64] });
    let full = segment(u32::MAX, 16, 1200, &[1; SEGMENT_PAYLOAD_LIMIT]);
    assert_eq!(full.as_bytes().len(), PACKET_LIMIT);
}

#[test]
fn segment_refuses_malformed_headers_and_ranges() {
    for (offset, total, len) in
        [(0, 0, 1), (0, 1201, 1), (0, 8, 0), (4, 8, 5), (0, 1200, 1185), (u16::MAX, 8, 1)]
    {
        assert!(Segment::new(1, offset, total, &vec![0; len]).is_err(), "{offset} {total} {len}");
    }
    let good = segment(1, 0, 8, &[9; 8]);
    let good = good.as_bytes();
    for (index, value) in [(0, 0x44), (1, 2), (2, 1), (3, 1), (14, 1), (15, 1), (13, 7)] {
        let mut bad = good.to_vec();
        *bad.get_mut(index).expect("header byte") = value;
        assert!(Segment::decode(&bad).is_err(), "byte {index}");
    }
    assert!(Segment::decode(good.get(..SEGMENT_HEADER_LEN - 1).expect("short")).is_err());
    assert!(Segment::decode(good.get(..good.len() - 1).expect("truncated")).is_err());
    let mut trailing = good.to_vec();
    trailing.push(0);
    assert!(Segment::decode(&trailing).is_err());
}

#[test]
fn reassembles_8_64_and_1200_from_reordered_duplicate_fragments() {
    for (len, fragment) in [(8, 3), (64, 16), (1200, 100)] {
        let bytes = record(len);
        let mut segments: Vec<_> = bytes
            .chunks(fragment)
            .enumerate()
            .map(|(index, chunk)| segment(5, index * fragment, len, chunk))
            .collect();
        segments.reverse();
        let first = segments.remove(0);
        let mut reassembler = Reassembler::try_new(TTL).expect("valid expiry");
        let now = Instant::now();
        assert!(push(&mut reassembler, now, &first).expect("first").is_none());
        assert!(push(&mut reassembler, now, &first).expect("duplicate").is_none());
        let mut delivered = None;
        for (index, encoded) in segments.iter().enumerate() {
            let result = push(&mut reassembler, now, encoded).expect("fragment");
            assert_eq!(result.is_some(), index + 1 == segments.len());
            delivered = delivered.or(result);
        }
        assert_eq!(delivered.expect("complete").as_bytes(), bytes);
        assert_eq!(reassembler.pending(), 0);
        assert_eq!(kind(push(&mut reassembler, now, &first)), ErrorKind::AlreadyExists);
    }
}

#[test]
fn conflicting_overlap_and_total_leave_state_intact() {
    let mut reassembler = Reassembler::try_new(TTL).expect("valid expiry");
    let now = Instant::now();
    assert!(push(&mut reassembler, now, &segment(12, 0, 8, &[1; 4])).expect("part").is_none());
    let conflict = segment(12, 2, 8, &[1, 2, 2, 2, 2, 2]);
    assert_eq!(kind(push(&mut reassembler, now, &conflict)), ErrorKind::InvalidInput);
    let other_total = segment(12, 4, 9, &[2; 5]);
    assert_eq!(kind(push(&mut reassembler, now, &other_total)), ErrorKind::InvalidInput);
    let overlap = segment(12, 2, 8, &[1, 1, 3, 3, 3, 3]);
    let done = push(&mut reassembler, now, &overlap).expect("consistent").expect("complete");
    assert_eq!(done.as_bytes(), &[1, 1, 1, 1, 3, 3, 3, 3]);
}

#[test]
fn expiry_at_ttl_frees_slots_and_full_slots_report_busy() {
    let mut reassembler = Reassembler::try_new(TTL).expect("valid expiry");
    assert!(Reassembler::try_new(Duration::ZERO).is_err());
    let now = Instant::now();
    for id in 10..=13 {
        assert!(push(&mut reassembler, now, &segment(id, 0, 8, &[1; 4])).expect("slot").is_none());
    }
    assert_eq!(reassembler.deadline(), now.checked_add(TTL));
    let extra = segment(14, 0, 8, &[1; 8]);
    assert_eq!(kind(push(&mut reassembler, now, &extra)), ErrorKind::Busy);
    let almost = TTL
        .checked_sub(Duration::from_nanos(1))
        .and_then(|ttl| now.checked_add(ttl))
        .expect("clock");
    assert_eq!(kind(push(&mut reassembler, almost, &extra)), ErrorKind::Busy);
    let at = now.checked_add(TTL).expect("clock");
    assert!(push(&mut reassembler, at, &extra).expect("expired slots").is_some());
    assert_eq!(reassembler.pending(), 0);
    // The expired record's late fragment starts over instead of completing.
    assert!(push(&mut reassembler, at, &segment(10, 4, 8, &[2; 4])).expect("restart").is_none());
}

#[test]
fn replay_window_rejects_delivered_and_stale_ids() {
    let mut reassembler = Reassembler::try_new(TTL).expect("valid expiry");
    let now = Instant::now();
    let whole = |id| segment(id, 0, 1, &[1]);
    for id in [3, 1, 2] {
        assert!(push(&mut reassembler, now, &whole(id)).expect("new").is_some(), "{id}");
    }
    for id in [1, 2, 3] {
        assert_eq!(kind(push(&mut reassembler, now, &whole(id))), ErrorKind::AlreadyExists);
    }
    assert!(push(&mut reassembler, now, &whole(0)).expect("in window").is_some());
    assert!(push(&mut reassembler, now, &segment(70, 0, 2, &[1])).expect("partial").is_none());
    assert!(push(&mut reassembler, now, &whole(200)).expect("jump").is_some());
    // Record 70 fell behind the window: its slot is gone and it is refused.
    assert_eq!(reassembler.pending(), 0);
    assert_eq!(
        kind(push(&mut reassembler, now, &segment(70, 1, 2, &[1]))),
        ErrorKind::AlreadyExists
    );
    assert_eq!(kind(push(&mut reassembler, now, &whole(136))), ErrorKind::AlreadyExists);
    assert!(push(&mut reassembler, now, &whole(137)).expect("oldest in window").is_some());
    assert!(push(&mut reassembler, now, &whole(u32::MAX)).expect("last id").is_some());
    assert_eq!(kind(push(&mut reassembler, now, &whole(u32::MAX))), ErrorKind::AlreadyExists);
}

#[cfg(not(miri))]
mod carrier {
    use core::num::NonZeroUsize;

    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

    use super::*;
    use crate::quic::{AddressValidation, client_config_with_roots, server_config};

    const CA: &[u8] = include_bytes!("fixtures/ca.der");
    const LEAF: &[u8] = include_bytes!("fixtures/leaf.der");
    const KEY: &[u8] = include_bytes!("fixtures/leaf.key.der");

    fn pair(frame: u16) -> (Records<&'static str>, Records<&'static str>, ClientConfig) {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(CA)).expect("fixture CA");
        let alpn = || vec![b"charon-records".to_vec()];
        let client_cfg = client_config_with_roots(alpn(), roots).expect("client TLS");
        let server_cfg = server_config(
            alpn(),
            vec![CertificateDer::from(LEAF)],
            PrivatePkcs8KeyDer::from(KEY).into(),
        )
        .expect("server TLS");
        let frame = NonZeroU16::new(frame).expect("frame");
        let ttl = Duration::from_millis(40);
        let client = Carrier::new("server", None, NonZeroUsize::MIN, AddressValidation::Handshake)
            .expect("client");
        let server =
            Carrier::new("client", Some(server_cfg), NonZeroUsize::MIN, AddressValidation::Retry)
                .expect("server");
        (
            Records::new(client, frame, ttl).expect("client records"),
            Records::new(server, frame, ttl).expect("server records"),
            client_cfg,
        )
    }

    #[test]
    fn frame_budget_is_checked() {
        let carrier = || {
            Carrier::new("peer", None, NonZeroUsize::MIN, AddressValidation::Handshake)
                .expect("carrier")
        };
        let frame = |bytes| NonZeroU16::new(bytes).expect("frame");
        assert!(Records::new(carrier(), frame(16), TTL).is_err());
        assert!(Records::new(carrier(), frame(17), Duration::ZERO).is_err());
        assert!(Records::new(carrier(), frame(17), TTL).is_ok());
    }

    #[test]
    fn segments_fit_the_frame_and_persist_until_advanced() {
        let (mut client, _server, client_cfg) = pair(64);
        let now = Instant::now();
        client.connect(now, client_cfg, TransportConfig::default(), "localhost").expect("connect");
        let mut segments = 0;
        let mut bytes = 0;
        while let Some(first) = client.poll(now).expect("poll").map(<[u8]>::to_vec) {
            assert!(first.len() <= 64 && first.len() > SEGMENT_HEADER_LEN);
            assert_eq!(client.poll(now).expect("backpressure"), Some(&first[..]));
            let decoded = Segment::decode(&first).expect("valid");
            assert_eq!(decoded.id, 0, "the Initial is the first record");
            assert_eq!(usize::from(decoded.offset), bytes);
            bytes += decoded.payload.len();
            segments += 1;
            client.advance().expect("advance");
            if bytes == usize::from(decoded.total) {
                break;
            }
        }
        assert_eq!((bytes, segments), (PACKET_LIMIT, PACKET_LIMIT.div_ceil(48)));
    }

    #[test]
    fn replaced_peer_refuses_previous_incarnation() {
        let (mut client, _server, client_cfg) = pair(128);
        let now = Instant::now();
        client.connect(now, client_cfg, TransportConfig::default(), "localhost").expect("connect");
        let old = client.poll(now).expect("poll").expect("segment").to_vec();
        let carrier =
            Carrier::new("client#2", None, NonZeroUsize::MIN, AddressValidation::Handshake)
                .expect("replacement");
        let frame = NonZeroU16::new(128).expect("frame");
        let mut replacement = Records::new(carrier, frame, TTL).expect("records");
        let refused = replacement.receive_from(now, &"client", &old).expect_err("stale peer");
        assert_eq!(refused.kind(), ErrorKind::InvalidInput);
        assert_eq!(replacement.pending_records(), 0);
        replacement.receive_from(now, &"client#2", &old).expect("fresh incarnation state");
        assert_eq!(replacement.pending_records(), 1);
    }

    /// Exchange a stream each way over a link that loses,
    /// reorders and duplicates segments on a fixed schedule.
    #[test]
    fn two_way_exchange_survives_loss_reordering_and_duplicates() {
        for frame in [64, 256, 1200] {
            exchange(frame);
        }
    }

    #[derive(Default)]
    struct Link {
        held: Option<Vec<u8>>,
        count: usize,
        replays: usize,
    }

    impl Link {
        /// Drop one segment in 97, duplicate one in 11 and swap one in 7 with
        /// its successor, each starting within the first seven segments. A
        /// swapped segment waits at most until its sender goes idle.
        fn carry(
            &mut self,
            now: Instant,
            segment: Vec<u8>,
            source: &'static str,
            dst: &mut Records<&'static str>,
        ) {
            self.count = self.count.wrapping_add(1);
            if self.count % 97 == 2 {
                return;
            }
            if self.count % 11 == 4 {
                self.deliver(now, &segment, source, dst);
                self.deliver(now, &segment, source, dst);
                return;
            }
            if self.count % 7 == 6 && self.held.is_none() {
                self.held = Some(segment);
                return;
            }
            self.deliver(now, &segment, source, dst);
            if let Some(held) = self.held.take() {
                self.deliver(now, &held, source, dst);
            }
        }

        fn deliver(
            &mut self,
            now: Instant,
            segment: &[u8],
            source: &'static str,
            dst: &mut Records<&'static str>,
        ) {
            match dst.receive_from(now, &source, segment) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                    self.replays = self.replays.saturating_add(1);
                }
                Err(error) => assert_eq!(error.kind(), ErrorKind::Busy, "unexpected refusal"),
            }
        }
    }

    fn exchange(frame: u16) {
        let (mut client, mut server, client_cfg) = pair(frame);
        let mut now = Instant::now();
        let id = client
            .connect(now, client_cfg, TransportConfig::default(), "localhost")
            .expect("connect");
        let (mut forward, mut backward) = (Link::default(), Link::default());
        let (mut client_sent, mut server_sent) = (false, false);
        let mut got = [false; 2];
        for step in 0..20_000 {
            assert!(step < 19_999, "exchange at frame {frame} timed out: {got:?}");
            let server_id = server.connections().next();
            got[0] |=
                turn(&mut server, server_id, &mut server_sent, b"server stream", b"client stream");
            got[1] |=
                turn(&mut client, Some(id), &mut client_sent, b"client stream", b"server stream");
            if got == [true; 2] {
                assert!(forward.count.min(backward.count) > 6, "every schedule branch ran");
                // A single-segment record's duplicate is a replay of a delivered ID.
                let replays = forward.replays.saturating_add(backward.replays);
                assert!(frame < 1200 || replays > 0, "duplicate records were refused");
                return;
            }
            let mut moved = false;
            for _ in 0..4 {
                moved |= pump(now, frame, &mut client, &mut server, &mut forward, "client");
                moved |= pump(now, frame, &mut server, &mut client, &mut backward, "server");
            }
            let tick = now.checked_add(Duration::from_millis(1)).expect("clock");
            // An idle link waits for the next retransmission or expiry.
            let idle = [client.deadline(), server.deadline()].into_iter().flatten().min();
            now = if moved { tick } else { idle.map_or(tick, |deadline| deadline.max(tick)) };
        }
    }

    /// Open the outgoing stream once the handshake finishes, then report
    /// whether the incoming stream arrived.
    fn turn(
        records: &mut Records<&'static str>,
        id: Option<ConnectionId<'static>>,
        sent: &mut bool,
        outgoing: &[u8],
        incoming: &[u8],
    ) -> bool {
        let Some(conn) = id.and_then(|id| records.connection(id)) else { return false };
        if !*sent && !conn.is_handshaking() {
            *sent = send_stream(conn, outgoing);
        }
        receive(conn, incoming)
    }

    fn pump(
        now: Instant,
        frame: u16,
        src: &mut Records<&'static str>,
        dst: &mut Records<&'static str>,
        link: &mut Link,
        source: &'static str,
    ) -> bool {
        let Some(bytes) = src.poll(now).expect("poll").map(<[u8]>::to_vec) else {
            if let Some(held) = link.held.take() {
                link.deliver(now, &held, source, dst);
            }
            return false;
        };
        assert!(bytes.len() <= usize::from(frame).min(PACKET_LIMIT));
        src.advance().expect("advance");
        link.carry(now, bytes, source, dst);
        true
    }

    /// Open and finish a stream once the peer's stream limit allows it.
    fn send_stream(conn: &mut Connection, data: &[u8]) -> bool {
        let Some(stream) = conn.streams().open(quinn_proto::Dir::Uni) else { return false };
        let mut writer = conn.send_stream(stream);
        assert_eq!(writer.write(data).expect("write"), data.len());
        writer.finish().expect("finish");
        true
    }

    fn receive(conn: &mut Connection, stream: &[u8]) -> bool {
        let Some(id) = conn.streams().accept(quinn_proto::Dir::Uni) else { return false };
        let mut reader = conn.recv_stream(id);
        let mut chunks = reader.read(true).expect("read");
        let chunk = chunks.next(64).expect("data").expect("chunk");
        assert_eq!(chunk.bytes.as_ref(), stream);
        let _finished = chunks.finalize();
        true
    }
}

/// Ten ID bits stay in step across a wrap and 959 lost records, and still
/// name the 63 records before the highest one delivered.
#[test]
fn truncated_ids_widen_around_the_highest_delivered_id() {
    let mut window = ReplayWindow::default();
    assert_eq!(window.widen(0x3ff, 0x3ff), Some(1023));
    window.mark(2000);
    for id in [1937, 2000, 2001, 2048, 2960] {
        assert_eq!(window.widen(id & 0x3ff, 0x3ff), Some(id));
    }
    let late: u32 = 2961;
    assert_eq!(window.widen(late & 0x3ff, 0x3ff), Some(1937), "one loss too many");
    window.mark(u32::MAX);
    assert_eq!(window.widen(0x3ff, 0x3ff), Some(u32::MAX));
    assert_eq!(window.widen(0, 0x3ff), None, "IDs do not wrap");
}
