//! The pure half of telling a reservation's granules intact after a
//! failed map: the lines of `/proc/self/maps`, read as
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
        let access = *access.as_array::<4>()?;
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
#[path = "../../tests/unit/linux/sys/maps.rs"]
mod tests;

#[cfg(kani)]
#[path = "../../tests/kani/linux/sys/maps.rs"]
mod proofs;
