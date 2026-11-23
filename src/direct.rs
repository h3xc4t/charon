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
/// ```
/// use core::num::NonZeroUsize;
/// use charon::direct::DirectAlign;
///
/// let align = DirectAlign::from_usize(4096, 512, 512).unwrap();
/// assert_eq!(align.mem_align().get(), 4096);
/// assert_eq!(align.offset_align().get(), 512);
/// assert_eq!(align.len_align().get(), 512);
/// ```
///
/// Private fields keep callers from bypassing the power-of-two check:
///
/// ```compile_fail,E0451
/// use core::num::NonZeroUsize;
/// use charon::direct::DirectAlign;
///
/// let three = NonZeroUsize::new(3).unwrap();
/// let _bad = DirectAlign {
///     mem_align: three,
///     offset_align: three,
///     len_align: three,
///     max_io_bytes: None,
/// };
/// ```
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
        let Some(mem) = NonZeroUsize::new(mem_align) else {
            return Err(ErrorKind::InvalidInput);
        };
        let Some(offset) = NonZeroUsize::new(offset_align) else {
            return Err(ErrorKind::InvalidInput);
        };
        let Some(len) = NonZeroUsize::new(len_align) else {
            return Err(ErrorKind::InvalidInput);
        };
        Self::new(mem, offset, len)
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
        if (ptr.addr() & self.mem_align.get().saturating_sub(1)) != 0 {
            return Err(ErrorKind::InvalidInput);
        }
        if (len & self.len_align.get().saturating_sub(1)) != 0 {
            return Err(ErrorKind::InvalidInput);
        }
        if let Some(max) = self.max_io_bytes
            && len > max.get()
        {
            return Err(ErrorKind::InvalidInput);
        }
        Ok(())
    }

    /// Validates a file byte `offset` against `offset_align`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `offset` is not a multiple of
    /// `offset_align`.
    pub const fn check_offset(&self, offset: u64) -> Result<(), ErrorKind> {
        let mask = u64_from_usize(self.offset_align.get()).saturating_sub(1);
        if (offset & mask) != 0 {
            return Err(ErrorKind::InvalidInput);
        }
        Ok(())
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
mod tests {
    use core::num::NonZeroUsize;

    use super::*;

    fn align_4k_512() -> DirectAlign {
        DirectAlign::from_usize(4096, 512, 512).expect("valid power-of-two alignments")
    }

    #[test]
    fn rejects_zero_and_non_power_of_two_alignments() {
        assert_eq!(DirectAlign::from_usize(0, 512, 512), Err(ErrorKind::InvalidInput));
        assert_eq!(DirectAlign::from_usize(4096, 0, 512), Err(ErrorKind::InvalidInput));
        assert_eq!(DirectAlign::from_usize(4096, 512, 0), Err(ErrorKind::InvalidInput));

        assert_eq!(DirectAlign::from_usize(3, 512, 512), Err(ErrorKind::InvalidInput));
        assert_eq!(DirectAlign::from_usize(4096, 513, 512), Err(ErrorKind::InvalidInput));
        assert_eq!(DirectAlign::from_usize(4096, 512, 1000), Err(ErrorKind::InvalidInput));

        let three = NonZeroUsize::new(3).expect("non-zero");
        let four_k = NonZeroUsize::new(4096).expect("non-zero");
        assert_eq!(DirectAlign::new(three, four_k, four_k), Err(ErrorKind::InvalidInput));
    }

    #[test]
    fn accepts_exact_and_multiple_alignments() {
        let align = align_4k_512();
        let aligned_ptr = core::ptr::without_provenance::<u8>(8192);
        assert_eq!(align.check_single(aligned_ptr, 1024, 1536), Ok(()));
    }

    #[test]
    fn rejects_unaligned_ptr_offset_and_len() {
        let align = align_4k_512();
        let aligned_ptr = core::ptr::without_provenance::<u8>(4096);
        let unaligned_ptr = core::ptr::without_provenance::<u8>(4096 + 8);

        assert_eq!(align.check_single(unaligned_ptr, 512, 0), Err(ErrorKind::InvalidInput));
        assert_eq!(align.check_single(aligned_ptr, 512, 1), Err(ErrorKind::InvalidInput));
        assert_eq!(align.check_single(aligned_ptr, 511, 0), Err(ErrorKind::InvalidInput));
    }

    #[test]
    fn zero_len_still_enforces_pointer_and_offset_alignment() {
        let align = align_4k_512();
        let aligned_ptr = core::ptr::without_provenance::<u8>(4096);
        let dangling_one = core::ptr::without_provenance::<u8>(1);

        assert_eq!(align.check_single(aligned_ptr, 0, 512), Ok(()));
        assert_eq!(align.check_single(dangling_one, 0, 512), Err(ErrorKind::InvalidInput));
        assert_eq!(align.check_single(aligned_ptr, 0, 511), Err(ErrorKind::InvalidInput));
    }

    #[test]
    fn enforces_optional_max_io_bytes() {
        let max = NonZeroUsize::new(4096).expect("non-zero");
        let align = align_4k_512().with_max_io_bytes(Some(max));
        let aligned_ptr = core::ptr::without_provenance::<u8>(4096);

        assert_eq!(align.max_io_bytes(), Some(max));
        assert_eq!(align.check_single(aligned_ptr, 0, 0), Ok(()));
        assert_eq!(align.check_single(aligned_ptr, 4096, 0), Ok(()));
        assert_eq!(align.check_single(aligned_ptr, 4096 + 512, 0), Err(ErrorKind::InvalidInput));
    }
}

#[cfg(kani)]
mod proofs {
    use core::num::NonZeroUsize;

    use super::*;

    #[kani::proof]
    fn direct_alignment_enforces_mem_offset_and_len() {
        let mem_shift: u32 = kani::any();
        let offset_shift: u32 = kani::any();
        let len_shift: u32 = kani::any();
        kani::assume(mem_shift <= 16);
        kani::assume(offset_shift <= 16);
        kani::assume(len_shift <= 16);

        let Some(mem_align) = NonZeroUsize::new(1_usize << mem_shift) else {
            unreachable!();
        };
        let Some(offset_align) = NonZeroUsize::new(1_usize << offset_shift) else {
            unreachable!();
        };
        let Some(len_align) = NonZeroUsize::new(1_usize << len_shift) else {
            unreachable!();
        };

        let Ok(mut align) = DirectAlign::new(mem_align, offset_align, len_align) else {
            unreachable!("every 1usize << shift is a power of two");
        };

        let has_max: bool = kani::any();
        let max_raw: usize = kani::any();
        kani::assume(max_raw > 0);
        let max_io = if has_max { NonZeroUsize::new(max_raw) } else { None };
        align = align.with_max_io_bytes(max_io);

        let addr: usize = kani::any();
        let len: usize = kani::any();
        let offset: u64 = kani::any();

        let ptr = core::ptr::without_provenance::<u8>(addr);
        let res = align.check_single(ptr, len, offset);

        let mem_ok = (addr % mem_align.get()) == 0;
        let len_ok = (len % len_align.get()) == 0;
        let max_ok = match max_io {
            Some(max) => len <= max.get(),
            None => true,
        };
        let off_ok = (offset % u64_from_usize(offset_align.get())) == 0;
        let expected_ok = mem_ok && len_ok && max_ok && off_ok;

        assert_eq!(res.is_ok(), expected_ok);
        if let Err(kind) = res {
            assert_eq!(kind, ErrorKind::InvalidInput);
        }

        // Non-power-of-two or zero alignments are rejected by construction.
        let bad: usize = kani::any();
        kani::assume(bad == 0 || !bad.is_power_of_two());
        assert!(DirectAlign::from_usize(bad, offset_align.get(), len_align.get()).is_err());
    }
}
