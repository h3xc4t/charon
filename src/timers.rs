//! A queue of deadlines for drivers whose kernel interface has no timer of
//! its own (epoll, completion ports). The earliest deadline becomes the
//! timeout of the driver's wait, so timers use no descriptors.

use alloc::collections::{BinaryHeap, VecDeque};
use core::cmp::Reverse;
use core::time::Duration;
use std::time::Instant;

use crate::cookie::CompletionCookie;
use crate::slots::BySlot;
use crate::sys::Event;

#[derive(Debug)]
#[cfg_attr(
    not(any(target_os = "linux", windows, test)),
    expect(dead_code, reason = "only epoll and IOCP keep their own timers")
)]
pub(crate) struct Timers {
    /// Deadlines, earliest first. Cancelled entries stay until they surface.
    heap: BinaryHeap<Reverse<(Instant, u64)>>,
    /// Timers that have neither fired nor been cancelled.
    live: BySlot<()>,
}

#[cfg_attr(
    not(any(target_os = "linux", windows, test)),
    expect(dead_code, reason = "only epoll and IOCP keep their own timers")
)]
impl Timers {
    /// Room for one timer per engine slot.
    pub(crate) fn new(capacity: usize) -> Self {
        Self { heap: BinaryHeap::with_capacity(capacity), live: BySlot::new(capacity) }
    }

    /// Starts a timer that fires `duration` from now. Returns `false` if
    /// the cookie's slot already has one.
    pub(crate) fn add(&mut self, cookie: CompletionCookie, duration: Duration) -> bool {
        if self.live.insert(cookie, ()).is_err() {
            return false;
        }
        // A deadline beyond what `Instant` can represent never fires.
        if let Some(deadline) = Instant::now().checked_add(duration) {
            self.heap.push(Reverse((deadline, cookie.raw_value())));
        }
        true
    }

    /// Stops a timer. Returns whether it was still pending.
    pub(crate) fn cancel(&mut self, cookie: CompletionCookie) -> bool {
        self.live.remove(cookie).is_some()
    }

    /// Moves every timer that is due into `out`.
    pub(crate) fn expire(&mut self, out: &mut VecDeque<Event>) {
        let now = Instant::now();
        while let Some(&Reverse((deadline, raw))) = self.heap.peek() {
            if deadline > now {
                break;
            }
            self.heap.pop();
            let cookie = CompletionCookie::new_with_raw_value(raw);
            if self.live.remove(cookie).is_some() {
                out.push_back(Event { cookie, result: Ok(0) });
            }
        }
    }

    /// Time until the next pending timer is due, if any.
    pub(crate) fn next_timeout(&mut self) -> Option<Duration> {
        while let Some(&Reverse((deadline, raw))) = self.heap.peek() {
            if self.live.get(CompletionCookie::new_with_raw_value(raw)).is_some() {
                return Some(deadline.saturating_duration_since(Instant::now()));
            }
            self.heap.pop();
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use arbitrary_int::u24;

    use super::*;
    use crate::op::SyscallOpKind;

    fn cookie(slot: u32) -> CompletionCookie {
        CompletionCookie::for_slot(SyscallOpKind::Timeout, u24::new(slot), 0)
    }

    #[test]
    fn fires_in_deadline_order_and_skips_cancelled() {
        let mut timers = Timers::new(4);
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
        std::thread::sleep(wait);
        timers.expire(&mut out);
        assert_eq!(out.pop_front().map(|event| event.cookie), Some(cookie(1)));
        assert_eq!(timers.next_timeout(), None);
    }

    #[test]
    fn unrepresentable_deadline_never_fires() {
        let mut timers = Timers::new(2);
        assert!(timers.add(cookie(1), Duration::MAX));
        assert_eq!(timers.next_timeout(), None);
        assert!(timers.cancel(cookie(1)));
    }
}
