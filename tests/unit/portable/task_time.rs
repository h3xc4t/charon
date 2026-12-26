use core::time::Duration;
use std::time::Instant;

use super::due;

#[test]
fn late_ticks_are_left_out() {
    let start = Instant::now();
    let after = |millis| start.checked_add(Duration::from_millis(millis)).expect("time");
    let period = Duration::from_millis(1500);
    let next = |now| due(start, period, now).expect("time");
    assert_eq!(next(start), after(1500));
    assert_eq!(next(after(1500)), after(1500));
    assert_eq!(next(after(2999)), after(1500));
    assert_eq!(next(after(3000)), after(3000));
    assert_eq!(next(after(7600)), after(7500));
}
