//! Finds a kernel function's number in the kernel's type information (BTF).

use crate::error::{Error, ErrorKind};
use crate::num::usize_from;

/// The number that a program calls the kernel function `name` by.
///
/// # Errors
/// `Unsupported` if this kernel has no type information or no such function.
pub(super) fn function(name: &str) -> Result<i32, Error> {
    let unsupported = || Error::new(ErrorKind::Unsupported);
    let types = std::fs::read("/sys/kernel/btf/vmlinux").map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound { unsupported() } else { error.into() }
    })?;
    find(&types, name).ok_or_else(unsupported)
}

/// The type number of the function `name`. `None` also for bytes in another format.
pub(super) fn find(types: &[u8], name: &str) -> Option<i32> {
    const MAGIC: [u8; 2] = 0xeb9f_u16.to_ne_bytes();
    const FUNCTION: u32 = 12;
    // `struct btf_header`: magic, version, flags, then the lengths and places as words.
    if types.first_chunk() != Some(&MAGIC) {
        return None;
    }
    let sections = types.get(usize_from(word(types, 4)?)..)?;
    let section = |place: usize| {
        let start = usize_from(word(types, place)?);
        sections.get(start..start.checked_add(usize_from(word(types, place.checked_add(4)?)?))?)
    };
    let (mut records, names) = (section(8)?, section(16)?);
    // Number 0 is `void` and has no record.
    let mut number = 1_i32;
    while !records.is_empty() {
        // `struct btf_type`: the place of the name, then the kind and a count.
        let info = word(records, 4)?;
        let kind = info >> 24 & 0x1f;
        if kind == FUNCTION {
            let rest = names.get(usize_from(word(records, 0)?)..)?;
            if rest.strip_prefix(name.as_bytes()).is_some_and(|rest| rest.first() == Some(&0)) {
                return Some(number);
            }
        }
        records = records.get(record_len(kind, usize_from(info & 0xffff))?..)?;
        number = number.checked_add(1)?;
    }
    None
}

/// Bytes that a type of this kind with `count` members takes.
fn record_len(kind: u32, count: usize) -> Option<usize> {
    let rest = match kind {
        // Pointers, forward declarations, names, qualifiers, functions, floats, type tags.
        2 | 7..=12 | 16 | 18 => 0,
        // Integers, variables, declaration tags.
        1 | 14 | 17 => 4,
        // Arrays.
        3 => 12,
        // Structures, unions, sections, 64-bit enumerations.
        4 | 5 | 15 | 19 => count.checked_mul(12)?,
        // Enumerations, prototypes.
        6 | 13 => count.checked_mul(8)?,
        _ => return None,
    };
    rest.checked_add(12)
}

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(*bytes.get(at..)?.first_chunk()?))
}

#[cfg(test)]
#[path = "../../../tests/unit/linux/net_xdp_btf.rs"]
mod tests;
