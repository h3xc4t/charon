//! A queue of deadlines for drivers whose kernel interface has no timer of
//! its own (epoll, event ports, Redox event scheme, completion ports). The earliest deadline becomes the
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
    not(any(target_os = "linux", kqueue, windows, event_ports, target_os = "redox", test)),
    expect(dead_code, reason = "no driver here keeps its own timers")
)]
pub(crate) struct Timers {
    /// Deadlines, earliest first. Cancelled entries stay until they surface.
    heap: BinaryHeap<Reverse<(Instant, u64)>>,
    /// Timers that have neither fired nor been cancelled.
    live: BySlot<()>,
}

#[cfg_attr(
    not(any(target_os = "linux", kqueue, windows, event_ports, target_os = "redox", test)),
    expect(dead_code, reason = "no driver here keeps its own timers")
)]
impl Timers {
    /// Room for one timer per engine slot.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::OutOfMemory`](crate::error::ErrorKind::OutOfMemory) if
    /// the tables cannot be allocated.
    pub(crate) fn new(capacity: usize) -> Result<Self, crate::error::Error> {
        let mut heap = BinaryHeap::new();
        heap.try_reserve_exact(capacity)?;
        Ok(Self { heap, live: BySlot::new(capacity)? })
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

    /// Whether no timer waits.
    #[cfg(target_os = "linux")]
    pub(crate) const fn is_empty(&self) -> bool {
        self.live.is_empty()
    }

    /// Stops a timer. Returns whether it was still pending.
    pub(crate) fn cancel(&mut self, cookie: CompletionCookie) -> bool {
        self.live.remove(cookie).is_some()
    }

    /// Moves every timer that is due into `out`.
    pub(crate) fn expire(&mut self, out: &mut VecDeque<Event>) {
        if self.live.is_empty() {
            // Only canceled timers can be left.
            self.heap.clear();
            return;
        }
        let now = Instant::now();
        while let Some(cookie) = self.due(now) {
            out.push_back(Event::new(cookie, Ok(0)));
        }
    }

    /// Takes one timer that is due by `now`, the earliest first.
    pub(crate) fn due(&mut self, now: Instant) -> Option<CompletionCookie> {
        while let Some(&Reverse((deadline, raw))) = self.heap.peek() {
            if deadline > now {
                return None;
            }
            self.heap.pop();
            let cookie = CompletionCookie::new_with_raw_value(raw);
            if self.live.remove(cookie).is_some() {
                return Some(cookie);
            }
        }
        None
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
#[path = "../tests/unit/portable/timers.rs"]
mod tests;
