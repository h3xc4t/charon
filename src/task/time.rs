//! Timers on a [`Handle`].

use core::future::{Future, poll_fn};
use core::pin::{Pin, pin};
use core::task::{Context, Poll, ready};
use core::time::Duration;
use std::time::Instant;

use super::handle::{Handle, Submission};
use super::io::{Failure, check, refusal};
use crate::error::{Error, ErrorKind};
use crate::op::SyscallOp;

/// The future of [`Handle::sleep`].
#[derive(Debug)]
#[must_use = "dropping it stops the timer"]
pub struct Sleep(Result<Submission, Option<Failure>>);

impl Future for Sleep {
    type Output = Result<(), Failure>;

    /// # Panics
    ///
    /// If it is polled after it was ready.
    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        match &mut self.0 {
            Ok(submission) => {
                Poll::Ready(check(ready!(Pin::new(submission).poll(context))).map(drop))
            }
            Err(failure) => Poll::Ready(Err(refusal(failure))),
        }
    }
}

impl Handle {
    /// Waits for `duration`, starting now and not at the first poll.
    ///
    /// The future fails with [`ErrorKind::Busy`] if the engine has no place for
    /// the timer, and with [`ErrorKind::Canceled`] if the engine ends first.
    pub fn sleep(&self, duration: Duration) -> Sleep {
        let submitted = self.submit_with([], duration, |duration, engine, []| {
            engine.submit(SyscallOp::Timeout { duration })
        });
        Sleep(submitted.map_err(|(error, _)| Some(Failure::refused(error))))
    }

    /// Waits until `deadline`, as [`sleep`](Self::sleep) does. A deadline that
    /// has passed ends at once.
    pub fn sleep_until(&self, deadline: Instant) -> Sleep {
        self.sleep(deadline.saturating_duration_since(Instant::now()))
    }

    /// Runs `future` for at most `duration` and drops it then. If both end
    /// together, the result of the future counts.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::TimedOut`], or the errors of [`sleep`](Self::sleep).
    pub async fn timeout<F: Future>(
        &self,
        duration: Duration,
        future: F,
    ) -> Result<F::Output, Error> {
        let mut future = pin!(future);
        let mut sleep = self.sleep(duration);
        poll_fn(|context| {
            if let Poll::Ready(output) = future.as_mut().poll(context) {
                return Poll::Ready(Ok(output));
            }
            ready!(Pin::new(&mut sleep).poll(context))?;
            Poll::Ready(Err(Error::new(ErrorKind::TimedOut)))
        })
        .await
    }

    /// Ticks after each `period`, counted from now. Ticks that nobody waited
    /// for in time are left out.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`] if `period` is zero.
    pub fn interval(&self, period: Duration) -> Result<Interval, Error> {
        if period.is_zero() {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        Ok(Interval { handle: self.clone(), period, last: Instant::now(), waiting: None })
    }
}

/// The ticks of [`Handle::interval`]. With the feature `futures` it is a
/// `futures_core::Stream` that does not end.
#[derive(Debug)]
#[must_use = "it ticks only when asked for the next tick"]
pub struct Interval {
    handle: Handle,
    period: Duration,
    /// The last tick that is over.
    last: Instant,
    waiting: Option<(Instant, Sleep)>,
}

impl Interval {
    /// Waits for the next tick and returns the time it was due.
    ///
    /// Dropping the future loses no tick.
    ///
    /// # Errors
    ///
    /// Those of [`Handle::sleep`], and [`ErrorKind::InvalidInput`] if the
    /// clock cannot express the time.
    pub async fn tick(&mut self) -> Result<Instant, Failure> {
        poll_fn(|context| self.poll_tick(context)).await
    }

    pub(super) fn poll_tick(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Result<Instant, Failure>> {
        let (due, mut sleep) = if let Some(waiting) = self.waiting.take() {
            waiting
        } else {
            let Some(due) = due(self.last, self.period, Instant::now()) else {
                return Poll::Ready(Err(Failure::refused(Error::new(ErrorKind::InvalidInput))));
            };
            (due, self.handle.sleep_until(due))
        };
        match Pin::new(&mut sleep).poll(context) {
            Poll::Pending => {
                self.waiting = Some((due, sleep));
                Poll::Pending
            }
            Poll::Ready(Ok(())) => {
                self.last = due;
                Poll::Ready(Ok(due))
            }
            Poll::Ready(Err(failure)) => Poll::Ready(Err(failure)),
        }
    }
}

/// The tick after `last`, or the latest one that is over if there are several.
fn due(last: Instant, period: Duration, now: Instant) -> Option<Instant> {
    let next = last.checked_add(period)?;
    let late = now.saturating_duration_since(next).as_nanos();
    // The remainder is less than the period, so it is a `Duration` too.
    let into = late.checked_rem(period.as_nanos())?;
    let into = Duration::new(
        u64::try_from(into.checked_div(1_000_000_000)?).ok()?,
        u32::try_from(into.checked_rem(1_000_000_000)?).ok()?,
    );
    if now <= next { Some(next) } else { now.checked_sub(into) }
}

#[cfg(test)]
#[path = "../../tests/unit/portable/task_time.rs"]
mod tests;
