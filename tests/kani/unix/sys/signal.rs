use super::{AnySignal, Realtime, RealtimeSignal, Signal};

fn any_signal() -> AnySignal {
    if kani::any() {
        let index: usize = kani::any();
        kani::assume(index < Signal::COUNT);
        AnySignal::Standard(Signal::from_index(index).unwrap_or(Signal::Hangup))
    } else {
        let offset: u8 = kani::any();
        kani::assume(offset < RealtimeSignal::LIMIT);
        RealtimeSignal::new(offset).map_or(AnySignal::Standard(Signal::Hangup), AnySignal::Realtime)
    }
}

/// For any real-time range above the standard signals (32 and up on
/// Linux, 65 on FreeBSD), and for an empty one (`Realtime::NONE`, on
/// Apple systems and DragonFly), every signal the range numbers
/// decodes back to itself.
#[kani::proof]
fn numbers_round_trip() {
    let (min, max): (libc::c_int, libc::c_int) = (kani::any(), kani::any());
    kani::assume(min > max || (min >= 32 && min <= max));
    let range = Realtime { min, max };
    let signal = any_signal();
    if let Some(signo) = range.number(signal) {
        assert_eq!(range.signal(signo), Some(signal));
    }
}
