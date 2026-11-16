//! A queue of deadlines for drivers whose kernel interface has no timer of
//! its own (epoll, completion ports). The earliest deadline becomes the
//! timeout of the driver's wait, so timers use no descriptors.

use core::cmp::Reverse;
use core::time::Duration;
use std::collections::{BinaryHeap, HashSet, VecDeque};
use std::time::Instant;

use crate::cookie::CompletionCookie;
use crate::sys::Event;

#[derive(Debug, Default)]
#[cfg_attr(
    not(any(target_os = "linux", windows, test)),
    expect(dead_code, reason = "only epoll and IOCP keep their own timers")
)]
pub(crate) struct Timers {
    /// Deadlines, earliest first. Cancelled entries stay until they surface.
    heap: BinaryHeap<Reverse<(Instant, u64)>>,
    /// Raw cookies of timers that have neither fired nor been cancelled.
    live: HashSet<u64>,
}

#[cfg_attr(
    not(any(target_os = "linux", windows, test)),
    expect(dead_code, reason = "only epoll and IOCP keep their own timers")
)]
impl Timers {
    /// Starts a timer that fires `duration` from now.
    pub(crate) fn add(&mut self, cookie: CompletionCookie, duration: Duration) {
        // A deadline beyond what `Instant` can represent never fires.
        if let Some(deadline) = Instant::now().checked_add(duration) {
            self.heap.push(Reverse((deadline, cookie.raw_value())));
        }
        self.live.insert(cookie.raw_value());
    }

    /// Stops a timer. Returns whether it was still pending.
    pub(crate) fn cancel(&mut self, cookie: CompletionCookie) -> bool {
        self.live.remove(&cookie.raw_value())
    }

    /// Moves every timer that is due into `out`.
    pub(crate) fn expire(&mut self, out: &mut VecDeque<Event>) {
        let now = Instant::now();
        while let Some(&Reverse((deadline, raw))) = self.heap.peek() {
            if deadline > now {
                break;
            }
            self.heap.pop();
            if self.live.remove(&raw) {
                out.push_back(Event {
                    cookie: CompletionCookie::new_with_raw_value(raw),
                    result: Ok(0),
                });
            }
        }
    }

    /// Time until the next pending timer is due, if any.
    pub(crate) fn next_timeout(&mut self) -> Option<Duration> {
        while let Some(&Reverse((deadline, raw))) = self.heap.peek() {
            if self.live.contains(&raw) {
                return Some(deadline.saturating_duration_since(Instant::now()));
            }
            self.heap.pop();
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::op::SyscallOpKind;

    fn cookie(slot: u32) -> CompletionCookie {
        CompletionCookie::for_slot(SyscallOpKind::Timeout, slot, 0)
    }

    #[test]
    fn fires_in_deadline_order_and_skips_cancelled() {
        let mut timers = Timers::default();
        timers.add(cookie(1), Duration::from_millis(20));
        timers.add(cookie(2), Duration::ZERO);
        timers.add(cookie(3), Duration::ZERO);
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
        let mut timers = Timers::default();
        timers.add(cookie(1), Duration::MAX);
        assert_eq!(timers.next_timeout(), None);
        assert!(timers.cancel(cookie(1)));
    }
}
