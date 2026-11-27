//! Direct I/O alignment requirements and eager submission checks.
//!
//! Direct (unbuffered) file I/O bypasses the kernel page cache and imposes
//! strict power-of-two alignment rules on the caller's buffer address, file
//! offset, and transfer length (and, on some devices, a per-transfer size cap).
//! [`DirectAlign`] captures those bounds once when a descriptor is registered
//! and enforces them before a request is handed to a driver.

use core::num::NonZeroUsize;

use crate::error::ErrorKind;
use crate::num::u64_from_usize;

/// Power-of-two alignment constraints for direct (unbuffered) I/O.
///
/// Every direct I/O transfer must satisfy all three alignments (`mem_align`,
/// `offset_align`, and `len_align`), plus `max_io_bytes` when reported by the
/// kernel or device.
///
#[doc = include_str!("../tests/doctest/examples/portable/direct/direct_align.md")]
///
/// Private fields keep callers from bypassing the power-of-two check:
///
#[doc = include_str!("../tests/doctest/compile-fail/portable/direct/direct_align.md")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DirectAlign {
    mem_align: NonZeroUsize,
    offset_align: NonZeroUsize,
    len_align: NonZeroUsize,
    max_io_bytes: Option<NonZeroUsize>,
}

impl DirectAlign {
    /// Builds a [`DirectAlign`] after verifying every alignment is a power of
    /// two.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if any of `mem_align`,
    /// `offset_align`, or `len_align` is not a power of two.
    pub const fn new(
        mem_align: NonZeroUsize,
        offset_align: NonZeroUsize,
        len_align: NonZeroUsize,
    ) -> Result<Self, ErrorKind> {
        if !mem_align.is_power_of_two()
            || !offset_align.is_power_of_two()
            || !len_align.is_power_of_two()
        {
            return Err(ErrorKind::InvalidInput);
        }
        Ok(Self { mem_align, offset_align, len_align, max_io_bytes: None })
    }

    /// Builds a [`DirectAlign`] from `usize` byte alignments.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if any alignment is zero or not a
    /// power of two.
    pub const fn from_usize(
        mem_align: usize,
        offset_align: usize,
        len_align: usize,
    ) -> Result<Self, ErrorKind> {
        match (
            NonZeroUsize::new(mem_align),
            NonZeroUsize::new(offset_align),
            NonZeroUsize::new(len_align),
        ) {
            (Some(mem), Some(offset), Some(len)) => Self::new(mem, offset, len),
            _ => Err(ErrorKind::InvalidInput),
        }
    }

    /// Attaches or clears an optional maximum transfer length in bytes.
    #[must_use]
    pub const fn with_max_io_bytes(mut self, max_io_bytes: Option<NonZeroUsize>) -> Self {
        self.max_io_bytes = max_io_bytes;
        self
    }

    /// Required alignment in bytes of the user-space buffer pointer.
    #[must_use]
    pub const fn mem_align(&self) -> NonZeroUsize {
        self.mem_align
    }

    /// Required alignment in bytes of the file byte offset.
    #[must_use]
    pub const fn offset_align(&self) -> NonZeroUsize {
        self.offset_align
    }

    /// Required alignment in bytes of the transfer length.
    #[must_use]
    pub const fn len_align(&self) -> NonZeroUsize {
        self.len_align
    }

    /// Optional per-transfer upper bound in bytes reported by the target.
    #[must_use]
    pub const fn max_io_bytes(&self) -> Option<NonZeroUsize> {
        self.max_io_bytes
    }

    /// Validates one memory segment `(ptr, len)` against `mem_align`,
    /// `len_align`, and `max_io_bytes`.
    ///
    /// Uses strict provenance via `ptr.addr()`. A zero-length transfer still
    /// enforces pointer alignment (`0` satisfies `len_align` and any
    /// `max_io_bytes`, while an unaligned address is rejected).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `ptr` is not aligned to
    /// `mem_align`, `len` is not a multiple of `len_align`, or `len` exceeds
    /// `max_io_bytes`.
    pub fn check_segment(&self, ptr: *const u8, len: usize) -> Result<(), ErrorKind> {
        (ptr.addr().is_multiple_of(self.mem_align.get())
            && len.is_multiple_of(self.len_align.get())
            && self.max_io_bytes.is_none_or(|max| len <= max.get()))
        .ok_or(ErrorKind::InvalidInput)
    }

    /// Validates a file byte `offset` against `offset_align`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `offset` is not a multiple of
    /// `offset_align`.
    pub const fn check_offset(&self, offset: u64) -> Result<(), ErrorKind> {
        if offset.is_multiple_of(u64_from_usize(self.offset_align.get())) {
            Ok(())
        } else {
            Err(ErrorKind::InvalidInput)
        }
    }

    /// Validates a single-buffer direct transfer `(ptr, len, offset)`.
    ///
    /// Both `ptr` alignment and `offset` alignment are checked even when
    /// `len == 0` so empty direct transfers never silently accept unaligned
    /// buffers or offsets.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `offset`, `ptr`, or `len`
    /// violates the alignment or size rules.
    pub fn check_single(&self, ptr: *const u8, len: usize, offset: u64) -> Result<(), ErrorKind> {
        self.check_offset(offset)?;
        self.check_segment(ptr, len)
    }
}

#[cfg(test)]
#[path = "../tests/unit/portable/direct.rs"]
mod tests;

#[cfg(kani)]
#[path = "../tests/kani/portable/direct.rs"]
mod proofs;
