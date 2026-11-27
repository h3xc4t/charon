use core::ptr::NonNull;

use super::*;

const BASE: usize = 0x7f00_0000_0000;

fn tag() -> Tag {
    Tag::of(NonNull::new(core::ptr::without_provenance_mut(BASE)).expect("not null"))
}

fn ours(from: usize, to: usize) -> String {
    format!("{from:x}-{to:x} ---p 00000000 00:00 0                  [anon:charon:{BASE:016x}]")
}

fn cover(start: usize, end: usize, lines: &[String]) -> bool {
    let mut cover = Cover::new(start, end, tag());
    for line in lines {
        cover.line(line.as_bytes());
    }
    cover.intact()
}

#[test]
fn the_name_is_the_base_in_hexadecimal() {
    assert_eq!(&tag().name(), b"charon:00007f0000000000\0");
}

#[test]
fn our_mappings_cover_the_range() {
    let (start, end) = (BASE + 0x1000, BASE + 0x3000);
    let before = "5555000-5556000 r-xp 00001000 fd:01 1234   /usr/bin/x".to_owned();
    assert!(cover(start, end, &[before.clone(), ours(BASE, BASE + 0x4000)]));
    // Split where commits changed access, still covering.
    let split = [ours(BASE, start + 0x1000), ours(start + 0x1000, end)];
    assert!(cover(start, end, &split));
}

#[test]
fn anything_else_breaks_the_cover() {
    let (start, end) = (BASE + 0x1000, BASE + 0x3000);
    // A hole: nothing covers the end.
    assert!(!cover(start, end, &[ours(BASE, start + 0x1000)]));
    // A gap in the middle.
    assert!(!cover(start, end, &[ours(BASE, start), ours(start + 0x1000, end)]));
    // Accessible, a file, or another reservation's name.
    let access = format!("{start:x}-{end:x} rw-p 00000000 00:00 0   [anon:charon:{BASE:016x}]");
    let file = format!("{start:x}-{end:x} ---p 00000000 fd:01 99   /tmp/f");
    let other = format!("{start:x}-{end:x} ---p 00000000 00:00 0   [anon:charon:{:016x}]", 1);
    let unnamed = format!("{start:x}-{end:x} ---p 00000000 00:00 0");
    for line in [access, file, other, unnamed] {
        assert!(!cover(start, end, core::slice::from_ref(&line)), "{line}");
    }
    // A line it cannot read, even outside the range.
    assert!(!cover(start, end, &["garbage".to_owned(), ours(BASE, end)]));
    assert!(!cover(start, end, &[ours(BASE, end), "1-0 ---p 0 0:0 0".to_owned()]));
}

#[test]
fn mappings_outside_the_range_do_not_matter() {
    let (start, end) = (BASE + 0x1000, BASE + 0x2000);
    let low = format!("{BASE:x}-{start:x} rw-p 00000000 00:00 0");
    let high = format!("{end:x}-{:x} rw-p 00000000 00:00 0", end + 0x1000);
    assert!(cover(start, end, &[low, ours(start, end), high]));
}
