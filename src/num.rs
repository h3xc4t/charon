//! The crate's only numeric `as` casts, each provably lossless.

// Every supported target has a pointer width of at least 32 bits, so
// `u32 -> usize` never truncates.
const _: () = assert!(usize::BITS >= u32::BITS, "usize must hold every u32");

/// Widens a `u32` to `usize`.
#[expect(
    clippy::as_conversions,
    reason = "lossless: usize is at least 32 bits (asserted above); `From` is not implemented"
)]
pub(crate) const fn usize_from(value: u32) -> usize {
    value as usize
}

// Every supported target has a pointer width of at most 64 bits, so
// `usize -> u64` never truncates.
const _: () = assert!(usize::BITS <= u64::BITS, "usize must fit in u64");

/// Widens a `usize` to `u64`.
#[expect(
    clippy::as_conversions,
    reason = "lossless: usize is at most 64 bits (asserted above); `From` is not implemented"
)]
pub(crate) const fn u64_from_usize(value: usize) -> u64 {
    value as u64
}

#[cfg(test)]
mod u64_tests {
    use super::u64_from_usize;

    #[test]
    fn u64_from_usize_preserves_extremes() {
        assert_eq!(u64_from_usize(0), 0);
        assert_eq!(u64_from_usize(1), 1);
        assert_eq!(u64_from_usize(usize::MAX), usize::MAX.try_into().unwrap_or(u64::MAX));
        // Exact round-trip back to usize.
        assert_eq!(usize::try_from(u64_from_usize(usize::MAX)), Ok(usize::MAX));
    }
}

#[cfg(kani)]
mod u64_proofs {
    use super::u64_from_usize;

    #[kani::proof]
    fn u64_from_usize_is_lossless() {
        let value: usize = kani::any();
        let widened = u64_from_usize(value);
        assert_eq!(usize::try_from(widened), Ok(value));
    }
}

/// Widens a `u8` to `u32` in a `const fn`, where `From` cannot be called.
#[expect(clippy::as_conversions, reason = "lossless: u32 holds every u8")]
pub(crate) const fn u32_from_u8(value: u8) -> u32 {
    value as u32
}

/// The `MADV_*` number of `advice`, for io_uring's 32-bit advice field.
#[cfg(target_os = "linux")]
#[expect(
    clippy::as_conversions,
    reason = "lossless: rustix's `Advice` is a fieldless `repr(u32)` enum of the `MADV_*` values"
)]
pub(crate) const fn madvise_code(advice: rustix::mm::Advice) -> u32 {
    advice as u32
}

/// Splits a 64-bit value into its low and high 32-bit halves (the two
/// offset fields of an `OVERLAPPED`).
#[cfg_attr(
    not(any(windows, test)),
    expect(dead_code, reason = "only the Windows drivers split offsets")
)]
pub(crate) fn split_u64(value: u64) -> (u32, u32) {
    let low = u32::try_from(value & u64::from(u32::MAX)).unwrap_or(0);
    let high = value.checked_shr(u32::BITS).and_then(|high| u32::try_from(high).ok()).unwrap_or(0);
    (low, high)
}

/// Rounds a duration up to whole milliseconds, and to at least one.
///
/// rustix encodes a kqueue timer whose millisecond part is zero as whole
/// seconds, which would drop a sub-millisecond part; rounding up keeps the
/// timer from firing early.
#[cfg_attr(
    not(any(kqueue, test)),
    expect(dead_code, reason = "only the kqueue driver rounds timers")
)]
pub(crate) fn round_up_to_millis(duration: core::time::Duration) -> core::time::Duration {
    use core::time::Duration;
    let nanos = duration.subsec_nanos() % 1_000_000;
    let rounded = match 1_000_000_u32.checked_sub(nanos) {
        Some(1_000_000) | None => duration,
        Some(missing) => duration.saturating_add(Duration::from_nanos(u64::from(missing))),
    };
    rounded.max(Duration::from_millis(1))
}

/// The index of the element at address `entry` in an array of `len`
/// elements of `size` bytes starting at address `base`, or `None` if
/// `entry` does not point exactly at one.
#[cfg_attr(
    not(any(windows, test)),
    expect(dead_code, reason = "only the IOCP driver maps packets to slots")
)]
pub(crate) fn element_index(base: usize, entry: usize, size: usize, len: usize) -> Option<usize> {
    let offset = entry.checked_sub(base)?;
    if offset.checked_rem(size)? != 0 {
        return None;
    }
    let index = offset.checked_div(size)?;
    (index < len).then_some(index)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversions() {
        assert_eq!(usize_from(u32::MAX), 4_294_967_295);
    }

    #[test]
    fn splits_into_halves() {
        assert_eq!(split_u64(0x1234_5678_9ABC_DEF0), (0x9ABC_DEF0, 0x1234_5678));
        assert_eq!(split_u64(u64::MAX), (u32::MAX, u32::MAX));
        assert_eq!(split_u64(0), (0, 0));
    }

    #[test]
    fn rounds_up_to_millis() {
        use core::time::Duration;
        let ms = Duration::from_millis;
        assert_eq!(round_up_to_millis(Duration::ZERO), ms(1));
        assert_eq!(round_up_to_millis(Duration::from_micros(500)), ms(1));
        assert_eq!(round_up_to_millis(ms(5)), ms(5));
        assert_eq!(round_up_to_millis(Duration::from_nanos(1_000_000_001)), ms(1001));
        assert_eq!(round_up_to_millis(Duration::from_secs(2)), ms(2000));
        assert_eq!(round_up_to_millis(Duration::MAX), Duration::MAX);
    }

    #[test]
    fn element_index_accepts_only_exact_elements() {
        assert_eq!(element_index(1000, 1000, 32, 4), Some(0));
        assert_eq!(element_index(1000, 1096, 32, 4), Some(3));
        assert_eq!(element_index(1000, 1128, 32, 4), None, "past the end");
        assert_eq!(element_index(1000, 1010, 32, 4), None, "inside an element");
        assert_eq!(element_index(1000, 999, 32, 4), None, "before the array");
        assert_eq!(element_index(1000, 1000, 0, 4), None, "zero-sized");
    }
}

/// Kani proofs: `cargo kani --lib` (see `docs/verification.md`).
#[cfg(kani)]
mod proofs {
    use core::time::Duration;

    use super::*;

    #[kani::proof]
    fn usize_from_is_lossless() {
        let value: u32 = kani::any();
        assert_eq!(u32::try_from(usize_from(value)), Ok(value));
    }

    #[kani::proof]
    fn split_u64_recombines() {
        let value: u64 = kani::any();
        let (low, high) = split_u64(value);
        assert_eq!(u64::from(high) << 32 | u64::from(low), value);
    }

    /// Rounded up, never early, by less than a millisecond, and to a whole
    /// millisecond unless that would pass `Duration::MAX`.
    #[kani::proof]
    fn round_up_to_millis_never_fires_early() {
        let nanos: u32 = kani::any();
        kani::assume(nanos < 1_000_000_000);
        let duration = Duration::new(kani::any(), nanos);
        let rounded = round_up_to_millis(duration);
        assert!(rounded >= duration);
        assert!(rounded >= Duration::from_millis(1));
        if duration.checked_add(Duration::from_millis(1)).is_some()
            && duration >= Duration::from_millis(1)
        {
            assert_eq!(rounded.subsec_nanos() % 1_000_000, 0);
            assert!(rounded - duration < Duration::from_millis(1));
        }
    }

    /// `Some(index)` exactly for the address of element `index`, for one
    /// element size. Symbolic 64-bit division is beyond the solver, so the
    /// size is a constant per harness: `OVERLAPPED`'s 32 bytes, plus an odd
    /// and a page-sized one.
    fn element_index_is_exact<const SIZE: usize>() {
        let (base, entry, len): (usize, usize, usize) = (kani::any(), kani::any(), kani::any());
        let at = |index: usize| index.checked_mul(SIZE).and_then(|offset| base.checked_add(offset));
        if let Some(index) = element_index(base, entry, SIZE, len) {
            assert!(index < len);
            assert_eq!(at(index), Some(entry));
        }
        let index: usize = kani::any();
        kani::assume(index < len);
        if let Some(address) = at(index) {
            assert_eq!(element_index(base, address, SIZE, len), Some(index));
        }
    }

    #[kani::proof]
    fn element_index_is_exact_for_overlapped() {
        element_index_is_exact::<32>();
    }

    #[kani::proof]
    fn element_index_is_exact_for_odd_sizes() {
        element_index_is_exact::<3>();
    }

    #[kani::proof]
    fn element_index_is_exact_for_pages() {
        element_index_is_exact::<4096>();
    }

    #[kani::proof]
    fn element_index_rejects_zero_sizes() {
        assert_eq!(element_index(kani::any(), kani::any(), 0, kani::any()), None);
    }
}
