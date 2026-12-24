use super::*;

#[kani::proof]
fn duration_conversions_never_underround() {
    let secs: u64 = kani::any();
    let nanos: u32 = kani::any();
    kani::assume(nanos < 1_000_000_000);
    let dur = Duration::new(secs, nanos);

    if let Ok(s32) = duration_to_secs_ceil_u32(dur) {
        let rounded = Duration::from_secs(u64::from(s32));
        assert!(rounded >= dur);
    }
    if let Ok(s16) = duration_to_secs_ceil_u16(dur) {
        let rounded = Duration::from_secs(u64::from(s16));
        assert!(rounded >= dur);
    }
}

/// Whether `count` units are the fewest that cover `secs` and `nanos`, with `per_sec` units to
/// a second. Whole seconds convert exactly, so only the rest is rounded.
fn is_ceiling(count: u64, per_sec: u32, secs: u64, nanos: u32) -> bool {
    let unit = 1_000_000_000 / per_sec;
    // The conversion succeeded, so `secs` is small enough for the product.
    let rest = u32::try_from(count - secs * u64::from(per_sec)).unwrap();
    rest <= per_sec && rest * unit >= nanos && rest * unit - nanos < unit
}

#[kani::proof]
fn millis_round_up() {
    let (secs, nanos) = (kani::any::<u64>(), kani::any::<u32>());
    kani::assume(nanos < 1_000_000_000);
    if let Ok(ms) = duration_to_millis_ceil_u32(Duration::new(secs, nanos)) {
        assert!(is_ceiling(u64::from(ms), 1_000, secs, nanos));
    }
}

#[kani::proof]
fn micros_round_up() {
    let (secs, nanos) = (kani::any::<u64>(), kani::any::<u32>());
    kani::assume(nanos < 1_000_000_000);
    if let Ok(us) = duration_to_micros_ceil_i32(Duration::new(secs, nanos)) {
        assert!(us >= 0);
        assert!(is_ceiling(u64::from(us.unsigned_abs()), 1_000_000, secs, nanos));
    }
}

#[cfg(target_os = "linux")]
#[path = "../linux/options.rs"]
mod linux;
