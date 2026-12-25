//! Operations on sockets.

use std::net::Shutdown;

use charon::buf::{Heap, IoBuf};
use charon::error::{Error, ErrorKind};
use charon::net::{SocketAddress, SocketName};
use charon::op::{
    BorrowedDescriptor, OwnedDescriptor, PollInterest, SocketDomain, SocketType, SyscallOp,
    TargetDescriptor,
};
use charon::options::SocketSetup;
use charon::state::Unsubmitted;

use super::{FileId, OperationId, Owner, Pending, PlaceState};

/// An operation on a socket, which has a number like a file.
#[derive(Debug)]
pub enum SocketOperation {
    /// Create a socket. The completion has it.
    Create {
        /// The kind of address.
        domain: SocketDomain,
        /// How it carries data.
        kind: SocketType,
        /// Its options, set before anything else can see it.
        setup: Box<SocketSetup<'static>>,
    },
    /// Give a socket its own address.
    Bind(FileId, SocketName),
    /// Let a socket take connections, with this many waiting at most.
    Listen(FileId, u32),
    /// Take a connection. The completion has its socket.
    Accept(FileId),
    /// Connect to an address.
    Connect(FileId, SocketName),
    /// Receive up to this many bytes.
    Receive(FileId, usize),
    /// Send bytes.
    Send(FileId, IoBuf<Heap, Unsubmitted>),
    /// End one or both directions of a connection.
    Shutdown(FileId, Shutdown),
    /// Wait until a socket, pipe or device is ready.
    Poll(FileId, PollInterest),
}

fn borrowed(descriptor: &OwnedDescriptor) -> BorrowedDescriptor<'_> {
    core::cfg_select! {
        windows => { descriptor.as_handle() }
        _ => { std::os::fd::AsFd::as_fd(descriptor) }
    }
}

/// The address for an operation. A socket without a name has none.
const fn address(name: &SocketName) -> Result<SocketAddress<'_>, Error> {
    match name {
        SocketName::Ip(address) => Ok(SocketAddress::Ip(*address)),
        SocketName::Unix(address) => Ok(SocketAddress::Unix(address)),
        #[cfg(any(target_os = "linux", target_vendor = "apple"))]
        SocketName::Vsock(address) => Ok(SocketAddress::Vsock(*address)),
        _ => Err(Error::new(ErrorKind::InvalidInput)),
    }
}

impl Owner<'_, '_> {
    pub(super) fn submit_socket(
        &mut self,
        operation: SocketOperation,
        tag: u64,
    ) -> Result<OperationId, Error> {
        match operation {
            SocketOperation::Create { domain, kind, setup } => {
                self.submit_opening(SyscallOp::Socket { domain, kind, setup: Some(&setup) }, tag)
            }
            SocketOperation::Accept(socket) => {
                let target = self.target(socket)?;
                self.submit_opening(SyscallOp::Accept { target, setup: None }, tag)
            }
            SocketOperation::Bind(socket, name) => {
                let (target, address) = (self.target(socket)?, address(&name)?);
                self.start(SyscallOp::Bind { target, address }, tag)
            }
            SocketOperation::Connect(socket, name) => {
                let (target, address) = (self.target(socket)?, address(&name)?);
                self.start(SyscallOp::Connect { target, address }, tag)
            }
            SocketOperation::Listen(socket, backlog) => self.listen(socket, backlog, tag),
            SocketOperation::Receive(socket, len) => {
                let (target, buf) = (self.target(socket)?, IoBuf::try_heap(len)?);
                self.start(SyscallOp::Recv { target, buf }, tag)
            }
            SocketOperation::Send(socket, buf) => {
                let target = self.target(socket)?;
                self.start(SyscallOp::Send { target, buf }, tag)
            }
            SocketOperation::Shutdown(socket, how) => {
                let target = self.target(socket)?;
                self.start(SyscallOp::Shutdown { target, how }, tag)
            }
            SocketOperation::Poll(file, interest) => {
                let target = self.target(file)?;
                self.start(SyscallOp::PollReady { target, interest }, tag)
            }
        }
    }

    /// Take the socket back from the engine until it listens. Other operations on it are refused
    /// for that time.
    fn listen(&mut self, socket: FileId, backlog: u32, tag: u64) -> Result<OperationId, Error> {
        let id = self.file(socket)?.id();
        let descriptor = self.engine.unregister(id)?;
        let target = TargetDescriptor::Borrowed(borrowed(&descriptor));
        let submitted = self.engine.submit(SyscallOp::Listen { target, backlog });
        match submitted.map_err(|rejected| rejected.error) {
            Ok(ticket) => {
                self.place(socket)?.state = PlaceState::Listening(descriptor);
                Ok(self.admitted(tag, Pending::Running(ticket), Some(socket)))
            }
            Err(error) => {
                self.restore(socket, descriptor)?;
                Err(error)
            }
        }
    }

    /// Give the socket back to the engine, as a listener if it became one.
    pub(super) fn listening(&mut self, socket: FileId) -> Result<(), Error> {
        let place = self.place(socket)?;
        match core::mem::replace(&mut place.state, PlaceState::Reserved) {
            PlaceState::Listening(descriptor) => self.restore(socket, descriptor),
            other @ (PlaceState::Free | PlaceState::Reserved | PlaceState::Open(_)) => {
                place.state = other;
                Ok(())
            }
        }
    }

    pub(super) fn name(&mut self, socket: FileId, peer: bool) -> Result<SocketName, Error> {
        let socket = self.file(socket)?.id();
        if peer { self.engine.peer_address(socket) } else { self.engine.local_address(socket) }
    }
}
