//! How many workers serve one pool queue, and how much work they have.

use crate::sync::{AtomicU64, Ordering};

/// One member, above the load.
const MEMBER: u64 = 1 << 32;
const LOAD: u64 = MEMBER - 1;

/// A queue's members (live workers) in the high half and its load (tasks
/// queued or running) in the low half.
///
/// One word, so that a worker leaves only while every task still has a
/// member of its own. The order of changes to it is all that matters: the
/// queue publishes the tasks, so every access is relaxed.
#[derive(Debug)]
pub(crate) struct Crew(AtomicU64);

const fn split(word: u64) -> (u64, u64) {
    (word >> 32, word & LOAD)
}

impl Crew {
    #[cfg_attr(
        not(loom),
        expect(
            clippy::missing_const_for_fn,
            reason = "loom::sync::atomic::AtomicU64::new is not const"
        )
    )]
    pub(crate) fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    fn change(&self, change: impl Fn(u64, u64) -> Option<u64>) -> bool {
        self.0
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |word| {
                let (members, load) = split(word);
                change(members, load).map(|delta| word.wrapping_add(delta))
            })
            .is_ok()
    }

    /// Counts a worker started for no task in particular.
    pub(crate) fn join(&self) {
        self.0.fetch_add(MEMBER, Ordering::Relaxed);
    }

    /// Counts a task about to be queued, if a member is idle to take it.
    pub(crate) fn claim_idle(&self) -> bool {
        self.change(|members, load| (load < members).then_some(1))
    }

    /// Counts a task about to be queued, if there is a member to take it
    /// some time.
    pub(crate) fn claim(&self) -> bool {
        self.change(|members, load| (members > 0 && load < LOAD).then_some(1))
    }

    /// Counts a task together with a new member for it, below `most`
    /// members. The caller starts the worker, or takes this back with
    /// [`dismiss`](Self::dismiss).
    pub(crate) fn recruit(&self, most: u64) -> bool {
        self.change(|members, load| {
            (members < most.min(LOAD) && load < LOAD).then_some(MEMBER.wrapping_add(1))
        })
    }

    /// Takes back a [`recruit`](Self::recruit) whose worker did not start.
    pub(crate) fn dismiss(&self) {
        self.0.fetch_sub(MEMBER.wrapping_add(1), Ordering::Relaxed);
    }

    /// Counts a task as over, or as not queued after its claim.
    pub(crate) fn finish(&self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }

    /// Whether the calling worker, which found no task, may end: not while
    /// a claimed task would be left without a member. It is no longer
    /// counted then.
    pub(crate) fn leave(&self) -> bool {
        self.change(|members, load| (load < members).then_some(MEMBER.wrapping_neg()))
    }

    /// Members and load.
    #[cfg(test)]
    pub(crate) fn count(&self) -> (u64, u64) {
        split(self.0.load(Ordering::Relaxed))
    }
}

/// Run with
/// `cargo --config "target.'cfg(all())'.rustflags=['--cfg=loom']" test --release --lib crew::model`.
#[cfg(all(test, loom))]
#[path = "../tests/loom/portable/crew.rs"]
mod model;
