use super::*;

/// 1216-byte slots, as `quic::SharedQueue` has.
type Pair<'a> = Queues<&'a [AtomicU32], 304>;

fn memory(slots: usize) -> Vec<AtomicU32> {
    core::iter::repeat_with(|| AtomicU32::new(0))
        .take(slots.strict_mul(608).strict_add(HEADER))
        .collect()
}

fn pair(memory: &[AtomicU32]) -> (Pair<'_>, Pair<'_>) {
    let first = Pair::new(memory, End::First).expect("first");
    (first, Pair::new(memory, End::Second).expect("second"))
}

fn kind<T: core::fmt::Debug>(result: Result<T, Error>) -> ErrorKind {
    result.expect_err("refusal").kind()
}

#[test]
fn every_length_crosses_both_ways_past_the_wrap() {
    let memory = memory(4);
    let (mut a, mut b) = pair(&memory);
    // Start just below the wrap of the positions.
    for index in [16, 32, 48, 64] {
        memory[index].store(u32::MAX - 5, Ordering::Relaxed);
    }
    for end in [&mut a, &mut b] {
        (end.tail, end.head) = (u32::MAX - 5, u32::MAX - 5);
    }
    let mut buffer = [0; 1212];
    // Miri needs a second for each length.
    for len in (1..=1212_usize).step_by(if cfg!(miri) { 173 } else { 1 }) {
        let packet: Vec<u8> = (0..len).map(|at| (at ^ len).to_le_bytes()[0]).collect();
        assert_eq!(a.send(&packet), Ok(Wake::NotNeeded));
        assert_eq!(b.send(&packet[..1]), Ok(Wake::NotNeeded));
        assert_eq!(b.recv(&mut buffer), Ok((&packet[..], Wake::NotNeeded)));
        assert_eq!(a.recv(&mut buffer), Ok((&packet[..1], Wake::NotNeeded)));
    }
}

#[test]
fn full_and_empty_queues_ask_for_one_wake() {
    let memory = memory(2);
    let (mut a, mut b) = pair(&memory);
    let mut buffer = [0; 1212];
    assert_eq!(a.slots(), 2);
    assert_eq!(kind(b.recv(&mut buffer)), ErrorKind::WouldBlock);
    assert_eq!(a.send(&[1]), Ok(Wake::Needed));
    assert_eq!(a.send(&[2]), Ok(Wake::NotNeeded));
    assert_eq!(kind(a.send(&[3])), ErrorKind::WouldBlock);
    assert_eq!(b.recv(&mut buffer), Ok((&[1][..], Wake::Needed)));
    assert_eq!(b.recv(&mut buffer), Ok((&[2][..], Wake::NotNeeded)));
    for bad in [&[][..], &[0; 1213]] {
        assert_eq!(kind(a.send(bad)), ErrorKind::InvalidInput);
    }
    assert_eq!(a.send(&[3]), Ok(Wake::NotNeeded), "a refusal changes nothing");
}

#[test]
fn a_region_serves_one_pair_once() {
    let memory = memory(2);
    assert_eq!(kind(Pair::new(&memory, End::Second).map_err(|e| e.0)), ErrorKind::InvalidInput);
    let (mut a, mut b) = pair(&memory);
    for end in [End::First, End::Second] {
        assert_eq!(kind(Pair::new(&memory, end).map_err(|e| e.0)), ErrorKind::Busy);
    }
    assert_eq!(a.send(&[1]), Ok(Wake::NotNeeded));
    a.close();
    let mut buffer = [0; 1212];
    assert_eq!(kind(b.send(&[2])), ErrorKind::BrokenPipe);
    assert_eq!(b.recv(&mut buffer).expect("queued before the close").0, [1]);
    assert_eq!(kind(b.recv(&mut buffer)), ErrorKind::BrokenPipe);
    b.close();
    for end in [End::First, End::Second] {
        assert_eq!(kind(Pair::new(&memory, end).map_err(|e| e.0)), ErrorKind::Busy);
    }
}

#[test]
fn other_layouts_are_refused() {
    for words in [0, HEADER, HEADER + 607] {
        let memory = memory(1);
        let refused = Pair::new(&memory[..words], End::First).map_err(|e| e.0);
        assert_eq!(kind(refused), ErrorKind::InvalidInput);
    }
    assert_eq!(Pair::capacity(HEADER + 608 * 7), Some(4));
    let memory = memory(4);
    let _first = Pair::new(&memory, End::First).expect("first");
    let part = Pair::new(&memory[..HEADER + 608], End::Second).map_err(|e| e.0);
    assert_eq!(kind(part), ErrorKind::InvalidInput, "another size");
    memory[0].store(MAGIC + 1, Ordering::Relaxed);
    let other = Pair::new(&memory, End::Second).map_err(|e| e.0);
    assert_eq!(kind(other), ErrorKind::InvalidInput, "another version");
}

/// Whatever the peer writes, a call returns a bounded packet or an error, and the
/// first broken promise ends the path.
#[test]
fn a_hostile_peer_ends_the_path() {
    let mut buffer = [0; 1212];
    for length in [0, 1213, u32::MAX] {
        let memory = memory(2);
        let (mut a, mut b) = pair(&memory);
        assert_eq!(a.send(&[1]), Ok(Wake::NotNeeded));
        memory[HEADER].store(length, Ordering::Relaxed);
        assert_eq!(kind(b.recv(&mut buffer)), ErrorKind::InvalidInput);
        memory[HEADER].store(1, Ordering::Relaxed);
        assert_eq!(kind(b.recv(&mut buffer)), ErrorKind::InvalidInput);
        assert_eq!(kind(b.send(&[1])), ErrorKind::InvalidInput);
    }
    for position in [3, 1 << 31] {
        let memory = memory(2);
        let (mut a, mut b) = pair(&memory);
        memory[16].store(position, Ordering::Relaxed);
        assert_eq!(kind(b.recv(&mut buffer)), ErrorKind::InvalidInput);
        // The reader of what `a` writes.
        memory[32].store(position, Ordering::Relaxed);
        assert_eq!(kind(a.send(&[1])), ErrorKind::InvalidInput);
    }
}
