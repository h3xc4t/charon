//! Operations that start one after another.

use alloc::vec::Vec;
use charon::error::{Error, ErrorKind};
use charon::graph::{MAX_NODES, OpGraph};
use charon::op::{SyscallOp, SyscallOpKind, Ticket};
use charon::state::Running;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread::{self, ThreadId};

use super::memory::Buffers;
use super::{Host, HostError, Operation, OperationId, Owner, Pending, Request, SocketOperation};
use crate::fallible;

/// An operation of a chain, with its tag.
pub type Step = (Operation, u64);

/// What threads collect. Few do so at once.
pub(super) type Collected = Mutex<Vec<(ThreadId, Vec<Step>)>>;

impl Host {
    fn collecting(&self) -> MutexGuard<'_, Vec<(ThreadId, Vec<Step>)>> {
        self.collected.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Collect the operations that this thread submits from now on, instead of starting them, until
    /// [`Self::collection`]. [`Self::submit`] then gives the operation 0.
    ///
    /// # Errors
    ///
    /// `Busy` if this thread collects already.
    pub fn collect(&self) -> Result<(), HostError> {
        let (mut threads, this) = (self.collecting(), thread::current().id());
        if threads.iter().any(|&(thread, _)| thread == this) {
            return Err(ErrorKind::Busy.into());
        }
        threads.try_reserve(1).map_err(|_| fallible::NO_MEMORY)?;
        threads.push((this, Vec::new()));
        Ok(())
    }

    /// Stop collecting, and give what this thread submitted, for [`Self::submit_chain`].
    #[must_use]
    pub fn collection(&self) -> Vec<Step> {
        let (mut threads, this) = (self.collecting(), thread::current().id());
        let place = threads.iter().position(|&(thread, _)| thread == this);
        place.map_or_else(Vec::new, |place| threads.swap_remove(place).1)
    }

    /// Give the operation back unless this thread collects it.
    pub(super) fn keep(
        &self,
        operation: Operation,
        tag: u64,
    ) -> Result<Option<Operation>, HostError> {
        let (mut threads, this) = (self.collecting(), thread::current().id());
        let Some((_, steps)) = threads.iter_mut().find(|&&mut (thread, _)| thread == this) else {
            return Ok(Some(operation));
        };
        // Whoever takes its items would wait for a stream that never starts.
        if matches!(operation, Operation::Socket(SocketOperation::Stream { .. })) {
            return Err(ErrorKind::Unsupported.into());
        }
        steps.try_reserve(1).map_err(|_| fallible::NO_MEMORY)?;
        steps.push((operation, tag));
        Ok(None)
    }

    /// Stop collecting, and start what this thread submitted as a chain, or with `false` forget it.
    /// Gives the tags too, whose operations never end unless this succeeds with `true`.
    pub fn end_collection(&self, start: bool) -> (Vec<u64>, Result<(), HostError>) {
        let steps = self.collection();
        let mut tags = Vec::new();
        if tags.try_reserve_exact(steps.len()).is_err() {
            return (tags, Err(fallible::NO_MEMORY.into()));
        }
        tags.extend(steps.iter().map(|&(_, tag)| tag));
        let started = if start { self.submit_chain(steps).map(drop) } else { Ok(()) };
        (tags, started)
    }

    /// Ask the engine to stop every operation with this tag, such as one of a chain, whose number
    /// its caller did not get. Streams keep going.
    ///
    /// # Errors
    ///
    /// `NotFound` if none runs.
    pub fn cancel_tag(&self, tag: u64) -> Result<(), HostError> {
        self.ask(|reply| Request::CancelTag(tag, reply))
    }

    /// Start operations one after another: each once the one before it has completed in full. If one
    /// fails, is canceled or moves less than asked, the later ones end as canceled, without effect. A
    /// [`Operation::Sleep`] that ends counts as a failure. Each has a completion of its own.
    ///
    /// # Errors
    ///
    /// Nothing starts then. `InvalidInput` for no operation or more than [`MAX_NODES`], and for a
    /// [`Operation::Deadline`] that is not the second of two. `Unsupported` for an operation that a
    /// chain cannot have, and for a deadline without io_uring. Else as [`Self::submit`].
    pub fn submit_chain(&self, steps: Vec<Step>) -> Result<Vec<OperationId>, HostError> {
        #[cfg(windows)]
        let steps = {
            let mut steps = steps;
            steps.iter_mut().try_for_each(|(operation, _)| operation.anchor())?;
            steps
        };
        self.ask(|reply| Request::Chain(steps, reply))
    }
}

impl<'env, 'r> Owner<'_, 'env, 'r> {
    pub(super) fn cancel_tag(&mut self, tag: u64) -> Result<(), Error> {
        let mut found = false;
        for slot in 0..self.pending.len() {
            if self.pending.get(slot).and_then(Option::as_ref).is_some_and(|entry| entry.tag == tag)
            {
                found = true;
                self.cancel_slot(slot);
            }
        }
        if found { Ok(()) } else { Err(Error::new(ErrorKind::NotFound)) }
    }

    pub(super) fn submit_chain(&mut self, steps: Vec<Step>) -> Result<Vec<OperationId>, Error> {
        let invalid = Error::new(ErrorKind::InvalidInput);
        if steps.is_empty() || steps.len() > MAX_NODES {
            return Err(invalid);
        }
        self.admit(steps.len())?;
        let mut ids = fallible::list(steps.len())?;
        let mut tags = fallible::list(steps.len())?;
        let mut ops = fallible::list(steps.len())?;
        for (operation, tag) in steps {
            ops.push(self.plain(operation)?);
            tags.push(tag);
        }
        let mut tags = tags.into_iter();
        let mut admit = |owner: &mut Self, ticket: Ticket<'env, Running>| {
            let tag = tags.next().unwrap_or_default();
            ids.push(owner.admitted(tag, Pending::Running(ticket), None));
        };
        if ops.iter().any(|op| op.kind() == SyscallOpKind::LinkTimeout) {
            let pair = <[SyscallOp<'env, 'static, Buffers<'r>>; 2]>::try_from(ops);
            let pair = pair.map_err(|_| invalid)?;
            if pair[0].kind() == SyscallOpKind::LinkTimeout {
                return Err(invalid);
            }
            let tickets = self.engine.submit_chain(pair).map_err(|rejected| rejected.error)?;
            for ticket in tickets {
                admit(self, ticket);
            }
        } else {
            let graph = in_order(ops)?;
            let tickets = self.engine.submit_graph(graph).map_err(|rejected| rejected.error)?;
            for ticket in tickets {
                admit(self, ticket);
            }
        }
        Ok(ids)
    }
}

/// A graph of the operations, each after the one before it.
fn in_order<'env, 'r>(
    ops: Vec<SyscallOp<'env, 'static, Buffers<'r>>>,
) -> Result<OpGraph<'env, Buffers<'r>>, Error> {
    OpGraph::build(|builder| {
        let mut previous = None;
        for op in ops {
            let added = builder.add(op, previous.as_slice());
            previous = Some(added.map_err(|rejected| rejected.error)?);
        }
        Ok(())
    })
}
