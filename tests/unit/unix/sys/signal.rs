use super::{AnySignal, Realtime, RealtimeSignal, Signal};

/// Every signal this process can number decodes back to itself, so a
/// record of a signal a wait took is never dropped as unknown.
#[test]
fn every_signal_round_trips_in_this_process() {
    let range = Realtime::current();
    let realtime = (0..RealtimeSignal::LIMIT).filter_map(RealtimeSignal::new);
    let all = Signal::ALL.into_iter().map(AnySignal::from).chain(realtime.map(AnySignal::from));
    let mut numbered = 0_usize;
    for signal in all {
        let Some(signo) = range.number(signal) else { continue };
        assert_eq!(range.signal(signo), Some(signal), "{signal:?} as {signo}");
        numbered = numbered.checked_add(1).expect("count");
    }
    let realtime = (range.min..=range.max).count();
    assert_eq!(numbered, Signal::COUNT.checked_add(realtime).expect("count"));
}
