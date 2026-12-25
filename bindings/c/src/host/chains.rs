//! Operations that start one after another.

use alloc::vec::Vec;
use charon::error::{Error, ErrorKind};
use charon::graph::{MAX_NODES, OpGraph};
use charon::op::{SyscallOp, SyscallOpKind, Ticket};
use charon::state::Running;

use super::memory::Buffers;
use super::{Host, HostError, Operation, OperationId, Owner, Pending, Request};
use crate::fallible;

/// An operation of a chain, with its tag.
pub type Step = (Operation, u64);

impl Host {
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
