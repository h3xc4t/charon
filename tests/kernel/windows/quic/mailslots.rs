//! Mailslot pairs.

use super::*;
use crate::quic::Mailslots;

fn names() -> [String; 2] {
    let name = unique();
    [format!("{name}-near"), format!("{name}-far")]
}

/// The end that `peer_argument` names, or the first one.
fn open([local, peer]: &[String; 2]) -> Mailslots {
    Mailslots::open(local, peer).expect("open")
}

fn far(argument: &str) -> Mailslots {
    open(&[format!("{argument}-far"), format!("{argument}-near")])
}

#[test]
fn quic_and_limits() {
    let [near, far] = names();
    let mut a = Mailslots::open(&near, &far).expect("near");
    assert_eq!(kind(a.send(b"early")), ErrorKind::NotFound);
    let mut b = Mailslots::open(&far, &near).expect("far");
    assert_eq!(exercise(&mut a, &mut b), 16);
}

#[test]
fn quic_between_processes() {
    if let Some(name) = peer_argument() {
        return serve(&mut far(&name));
    }
    let name = unique();
    let mut near = open(&[format!("{name}-near"), format!("{name}-far")]);
    request(&mut near, spawn_peer("mailslots::quic_between_processes", &name));
}

#[test]
fn a_killed_peer_ends_the_path() {
    if let Some(name) = peer_argument() {
        return hang(&mut far(&name));
    }
    let name = unique();
    let mut near = open(&[format!("{name}-near"), format!("{name}-far")]);
    let peer = spawn_peer("mailslots::a_killed_peer_ends_the_path", &name);
    // Connect to the slot while its owner lives.
    wait_for("the peer's slot", || near.send(b"x").ok());
    kill(&mut near, peer);
    assert_eq!(kind(near.send(b"x")), ErrorKind::ConnectionReset);
    assert_eq!(kind(near.send(b"x")), ErrorKind::NotConnected);
}

/// What the peer sent is still read. The name's next owner gets nothing.
#[test]
fn a_new_slot_under_the_peers_name_is_not_the_peer() {
    let [near, far] = names();
    let mut a = Mailslots::open(&near, &far).expect("near");
    let mut b = Mailslots::open(&far, &near).expect("far");
    a.send(b"x").expect("send");
    b.send(b"last words").expect("send");
    drop(b);
    let mut next = Mailslots::open(&far, &near).expect("the name is free");
    assert_eq!(kind(a.send(b"x")), ErrorKind::ConnectionReset);
    assert_eq!(kind(a.send(b"x")), ErrorKind::NotConnected);
    assert_eq!(kind(read(&mut next)), ErrorKind::WouldBlock);
    assert_eq!(read(&mut a), Ok(b"last words".to_vec()));
}

#[test]
fn bad_names_and_taken_slots_are_refused() {
    let [near, far] = names();
    for bad in ["", "a/b", r"..\pipe\x", "."] {
        assert_eq!(kind(Mailslots::open(bad, &far)), ErrorKind::InvalidInput);
        assert_eq!(kind(Mailslots::open(&near, bad)), ErrorKind::InvalidInput);
    }
    let upper = near.to_uppercase();
    assert_eq!(kind(Mailslots::open(&near, &upper)), ErrorKind::InvalidInput);
    let _taken = Mailslots::open(&near, &far).expect("open");
    assert_eq!(kind(Mailslots::open(&upper, &far)), ErrorKind::AlreadyExists);
}

/// Windows ignores share modes on mailslots, so others can write too. The limit
/// counts their messages.
#[test]
fn another_writer_neither_breaks_the_path_nor_lifts_the_limit() {
    use std::io::Write as _;
    let [near, far] = names();
    let mut a = Mailslots::open(&near, &far).expect("near");
    let mut b = Mailslots::open(&far, &near).expect("far");
    a.send(b"x").expect("send");
    let path = format!(r"\\.\mailslot\{far}");
    let mut stranger = std::fs::OpenOptions::new().write(true).open(path).expect("open");
    for _ in 0..15 {
        assert_eq!(stranger.write(&[]).expect("an empty message"), 0);
    }
    assert_eq!(kind(a.send(b"y")), ErrorKind::WouldBlock);
    assert_eq!(read(&mut b), Ok(b"x".to_vec()));
    a.send(b"y").expect("room");
    for _ in 0..15 {
        assert_eq!(kind(read(&mut b)), ErrorKind::InvalidInput);
    }
    assert_eq!(read(&mut b), Ok(b"y".to_vec()));
}
