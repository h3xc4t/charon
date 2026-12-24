use arbitrary_int::u24;

use super::*;
use crate::op::SyscallOpKind;

fn cookie(slot: u32) -> CompletionCookie {
    CompletionCookie::for_slot(SyscallOpKind::Timeout, u24::new(slot), 0)
}

#[test]
fn fires_in_deadline_order_and_skips_cancelled() {
    let mut timers = Timers::new(4).expect("allocate");
    assert!(timers.add(cookie(1), Duration::from_millis(20)));
    assert!(timers.add(cookie(2), Duration::ZERO));
    assert!(timers.add(cookie(3), Duration::ZERO));
    assert!(!timers.add(cookie(3), Duration::ZERO), "slot already taken");
    assert!(timers.cancel(cookie(3)));
    assert!(!timers.cancel(cookie(3)));

    let mut out = VecDeque::new();
    timers.expire(&mut out);
    let fired: Vec<_> = out.drain(..).map(|event| event.cookie).collect();
    assert_eq!(fired, [cookie(2)]);

    let wait = timers.next_timeout().expect("one timer left");
    assert!(wait <= Duration::from_millis(20));
    // Redox can end a sleep early.
    while out.is_empty() {
        std::thread::sleep(timers.next_timeout().expect("one timer left"));
        timers.expire(&mut out);
    }
    assert_eq!(out.pop_front().map(|event| event.cookie), Some(cookie(1)));
    assert_eq!(timers.next_timeout(), None);
}

#[test]
fn unrepresentable_deadline_never_fires() {
    let mut timers = Timers::new(2).expect("allocate");
    assert!(timers.add(cookie(1), Duration::MAX));
    assert_eq!(timers.next_timeout(), None);
    assert!(timers.cancel(cookie(1)));
}
