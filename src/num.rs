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
