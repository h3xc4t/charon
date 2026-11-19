//! The pure half of telling a reservation's granules intact after a
//! failed map (decision 37): the lines of `/proc/self/maps`, read as
//! untrusted bytes, and whether they show a range wholly mapped with no
//! access under its reservation's own name. Compiled on every target
//! for tests, Miri and Kani; Linux reads the file (`sys::unix`).

use super::Tag;

/// Whether a range is covered, from its start, by mappings the
/// reservation named, with no access: the state [`reserve`] leaves.
/// Fed the lines of `/proc/self/maps` in any order; conservative, so
/// a line it cannot read, a gap, or a mapping of anyone else's in the
/// range makes it say no.
///
/// [`reserve`]: super::os::reserve
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cover {
    /// Every address from the range's start up to here is in a mapping
    /// that was ours.
    next: usize,
    end: usize,
    name: [u8; Tag::NAME_LEN],
    broken: bool,
}

impl Cover {
    /// Nothing seen yet of `start..end`, named `tag`.
    pub(crate) fn new(start: usize, end: usize, tag: Tag) -> Self {
        Self { next: start, end, name: tag.name(), broken: false }
    }

    /// Takes one line of `/proc/self/maps`, without its newline.
    pub(crate) fn line(&mut self, line: &[u8]) {
        match Entry::parse(line) {
            Some(entry) => {
                let ours = entry.access == *b"---p" && self.is_our_name(entry.name);
                self.add(entry.from, entry.to, ours);
            }
            None => self.broken = true,
        }
    }

    /// Takes the mapping `from..to`, ours or not. A mapping that ends
    /// before the uncovered part, or starts past the range, changes
    /// nothing; one that leaves a gap, or covers part of the range and
    /// is not ours, breaks the cover.
    pub(crate) const fn add(&mut self, from: usize, to: usize, ours: bool) {
        if to <= self.next || from >= self.end {
            return;
        }
        if from > self.next || !ours {
            self.broken = true;
            return;
        }
        self.next = to;
    }

    /// Whether the whole range was seen covered, by our mappings only.
    pub(crate) const fn intact(&self) -> bool {
        !self.broken && self.next >= self.end
    }

    /// `[anon:` the name without its nul `]`.
    fn is_our_name(&self, name: &[u8]) -> bool {
        let Some(name) = name.strip_prefix(b"[anon:") else { return false };
        let Some(name) = name.strip_suffix(b"]") else { return false };
        self.name.strip_suffix(&[0]).is_some_and(|ours| name == ours)
    }
}

/// One line of `/proc/self/maps`:
/// `from-to access offset device inode   name`.
struct Entry<'a> {
    from: usize,
    to: usize,
    access: [u8; 4],
    name: &'a [u8],
}

impl<'a> Entry<'a> {
    /// The line's fields, or `None` if it is not in that form.
    fn parse(line: &'a [u8]) -> Option<Self> {
        let (span, rest) = field(line)?;
        let (from, to) = split_once(span, b'-')?;
        let (from, to) = (hex(from)?, hex(to)?);
        if from >= to {
            return None;
        }
        let (access, rest) = field(rest)?;
        let access: [u8; 4] = access.try_into().ok()?;
        // Offset, device and inode.
        let (_, rest) = field(rest)?;
        let (_, rest) = field(rest)?;
        let (_, rest) = field(rest)?;
        let name = rest.trim_ascii_start();
        Some(Self { from, to, access, name })
    }
}

/// The field up to the next space, and what follows that space (empty
/// at the end of the line); `None` for an empty field.
fn field(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let line = line.trim_ascii_start();
    let (field, rest) = split_once(line, b' ').unwrap_or((line, &[]));
    (!field.is_empty()).then_some((field, rest))
}

fn split_once(bytes: &[u8], at: u8) -> Option<(&[u8], &[u8])> {
    let position = bytes.iter().position(|&byte| byte == at)?;
    let (head, tail) = bytes.split_at(position);
    Some((head, tail.get(1..)?))
}

/// Lower-case hexadecimal, as the kernel prints addresses; `None` if
/// empty, not hexadecimal, or too large.
fn hex(digits: &[u8]) -> Option<usize> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0_usize, |value, &digit| {
        let nibble = match digit {
            b'0'..=b'9' => digit.checked_sub(b'0')?,
            b'a'..=b'f' => digit.checked_sub(b'a')?.checked_add(10)?,
            _ => return None,
        };
        value.checked_mul(16)?.checked_add(usize::from(nibble))
    })
}

#[cfg(test)]
mod tests {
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
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Lines the solver takes: enough for a gap, an overlap and a
    /// mapping of anyone else's.
    const LINES: usize = 3;

    /// Whatever mappings it is fed, in any order: if the cover says
    /// intact, every address of the range lies in a mapping that was
    /// ours. A false yes would let a later map land on someone else's
    /// memory.
    #[kani::proof]
    #[kani::unwind(4)]
    fn intact_means_every_address_is_ours() {
        let (start, end): (usize, usize) = (kani::any(), kani::any());
        kani::assume(start < end);
        let mut cover = Cover { next: start, end, name: [0; Tag::NAME_LEN], broken: false };
        let entries: [(usize, usize, bool); LINES] = kani::any();
        for &(from, to, ours) in &entries {
            kani::assume(from < to);
            cover.add(from, to, ours);
        }
        let address: usize = kani::any();
        kani::assume(start <= address && address < end);
        if cover.intact() {
            let covered =
                entries.iter().any(|&(from, to, ours)| ours && from <= address && address < to);
            assert!(covered);
        }
    }
}
