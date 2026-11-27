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
    if let Ok(ms) = duration_to_millis_ceil_u32(dur) {
        assert_eq!(dur.is_zero(), ms == 0);
    }
    if let Ok(us) = duration_to_micros_ceil_i32(dur) {
        assert!(us >= 0);
        assert_eq!(dur.is_zero(), us == 0);
    }
}

#[cfg(target_os = "linux")]
#[path = "../linux/options.rs"]
mod linux;
