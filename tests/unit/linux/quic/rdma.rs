use alloc::collections::VecDeque;

use super::*;
use crate::num::usize_from;

/// One end and what is on its way to it: each message's count, and if it has a packet.
struct End {
    credits: Credits,
    inbox: VecDeque<(u32, bool)>,
}

/// `ends[from]` sends if it may. The peer must have a free message.
fn send(ends: &mut [End; 2], from: usize, packet: bool) -> bool {
    let [a, b] = ends;
    let (tx, rx) = if from == 0 { (a, b) } else { (b, a) };
    let may = if packet { tx.credits.may_send() } else { tx.credits.must_report() };
    if may {
        rx.inbox.push_back((tx.credits.taken, packet));
        tx.credits.sent();
        assert!(rx.inbox.len() <= usize_from(rx.credits.own), "a message without room");
    }
    may
}

fn take(ends: &mut [End; 2], at: usize) -> Option<bool> {
    let (count, packet) = ends[at].inbox.pop_front()?;
    ends[at].credits.received(count).expect("an honest count");
    Some(packet)
}

/// Both ends read until nothing is on its way. Then both can send.
fn settle(ends: &mut [End; 2]) {
    for round in 0.. {
        assert!(round < 20, "endless reports");
        for at in 0..2 {
            while take(ends, at).is_some() {}
            send(ends, at, false);
        }
        if ends.iter().all(|end| end.inbox.is_empty()) {
            assert!(ends.iter().all(|end| end.credits.may_send()), "stalled");
            return;
        }
    }
}

fn fill(ends: &mut [End; 2]) {
    for at in 0..2 {
        while send(ends, at, true) {}
    }
}

/// Whatever the order of steps, no message finds the peer without room, and once both
/// ends read, both can send again and the reports stop.
#[test]
fn credits_never_overrun_or_stall() {
    let mut random = 0x9e37_79b9_u32;
    for (own, peer) in [(4, 4), (4, 5), (5, 16), (64, 4), (7, 7)] {
        // Start close to where the counters wrap.
        let start = u32::MAX - 50;
        let end = |own, peer| {
            let credits = Credits::new(own, peer).expect("enough");
            let [sent, heard, taken, told] = [start; 4];
            End { credits: Credits { sent, heard, taken, told, ..credits }, inbox: VecDeque::new() }
        };
        let mut ends = [end(own, peer), end(peer, own)];
        for _ in 0..20_000 {
            random ^= random << 13;
            random ^= random >> 17;
            random ^= random << 5;
            let at = usize_from(random >> 8 & 1);
            match random >> 16 & 7 {
                0..=3 => drop(send(&mut ends, at, true)),
                4 | 5 => drop(take(&mut ends, at)),
                6 => drop(send(&mut ends, at, false)),
                _ => settle(&mut ends),
            }
        }
    }
}

#[test]
fn a_count_of_messages_never_sent_is_refused() {
    assert!(Credits::new(3, 4).is_none() && Credits::new(4, 3).is_none());
    let mut credits = Credits::new(4, 4).expect("enough");
    credits.sent();
    let before = credits;
    for count in [2, u32::MAX] {
        assert_eq!(credits.received(count).expect_err("count").kind(), ErrorKind::InvalidData);
        assert_eq!(credits, before);
    }
    credits.received(1).expect("one was sent");
    assert_eq!(credits.received(0).expect_err("backwards").kind(), ErrorKind::InvalidData);
}

/// Both ends fill the other without reading. The message kept for a report lets them go on.
#[test]
fn full_ends_recover() {
    for (own, peer) in [(4, 4), (4, 9), (16, 5)] {
        let end = |own, peer| End {
            credits: Credits::new(own, peer).expect("enough"),
            inbox: VecDeque::new(),
        };
        let mut ends = [end(own, peer), end(peer, own)];
        for _ in 0..10 {
            fill(&mut ends);
            settle(&mut ends);
        }
    }
}
