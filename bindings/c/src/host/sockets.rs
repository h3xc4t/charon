//! Operations on sockets.

use core::net::SocketAddr;
use core::num::{NonZeroU16, NonZeroU32};
use core::time::Duration;
use std::net::Shutdown;

use charon::buf::{Heap, IoBuf};
use charon::error::{Error, ErrorKind};
use charon::net::{
    HandleReceipt, ReceiveControl, SendPacketInfo, SendSegmentation, SocketAddress, SocketName,
};
use charon::op::{
    BorrowedDescriptor, FailureEffect, IpFamily, OwnedDescriptor, PollInterest, SocketDomain,
    SocketType, SyscallOp, TargetDescriptor, TerminalOutcome,
};
use charon::options::{SocketOption, SocketSetup};
use charon::path::{AddrBuf, KernelPath};
use charon::state::Unsubmitted;
use charon::stream::StreamKind;

use super::memory::Buffers;
#[cfg(unix)]
use super::slot;
use super::{FileId, OperationId, Output, Owner, Pending, PlaceState};
#[cfg(unix)]
use charon::net::HandleBuf;
#[cfg(unix)]
use charon::op::{HandleList, HandleTransfer, MAX_HANDLES};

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
    /// Take connections, receive or read until the end or until it is canceled. Each completion but
    /// the last has a socket, bytes or one datagram.
    Stream {
        /// What it does.
        kind: StreamKind,
        /// A listener, a socket, or a pipe or device to read.
        file: FileId,
        /// The items that it gives before it waits for [`Host::credit`](super::Host::credit).
        credit: NonZeroU32,
    },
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
    /// Send a datagram.
    SendMessage {
        /// The socket.
        socket: FileId,
        /// Its bytes.
        buf: IoBuf<Heap, Unsubmitted>,
        /// Where it goes, or `None` for the peer of a connected socket.
        to: Option<SocketAddr>,
        /// How to send it.
        details: SendDetails,
    },
    /// As `Send`, but the kernel reads the bytes in place. It ends once the kernel has let go of them.
    SendZeroCopy(FileId, IoBuf<Heap, Unsubmitted>),
    /// Receive a datagram of up to this many bytes, and who sent it.
    ReceiveFrom(FileId, usize),
    /// Receive the time at which a datagram was sent.
    ReceiveTransmitReport(FileId),
    /// Send a byte and copies of one to 16 open files over a connected Unix-domain socket.
    SendFiles {
        /// The socket.
        socket: FileId,
        /// The byte.
        marker: u8,
        /// The files, which stay open here.
        files: Vec<FileId>,
    },
    /// Receive a byte and the files sent with it, up to this many. More of them are a failure,
    /// and none is kept.
    ReceiveFiles(FileId, usize),
    /// Change an option of a socket.
    SetOption(FileId, SocketOption),
    /// Find the addresses of a host.
    Resolve {
        /// The name of the host, or an address.
        host: KernelPath,
        /// The port that each address gets.
        port: u16,
        /// Only addresses of this family.
        family: Option<IpFamily>,
    },
}

/// How to send a datagram.
#[derive(Debug, Default, Clone, Copy)]
pub struct SendDetails {
    /// The address and the interface to send from.
    pub packet_info: Option<SendPacketInfo>,
    /// The size of the datagrams that the system cuts the bytes into.
    pub segment: Option<NonZeroU16>,
    /// When to send it, on the clock of the socket.
    pub transmit_time: Option<Duration>,
    /// The kernel reads the bytes in place. It ends once the kernel has let go of them.
    pub zero_copy: bool,
}

impl SocketOperation {
    pub(crate) const fn send_to(
        socket: u64,
        buf: IoBuf<Heap, Unsubmitted>,
        to: Option<SocketAddr>,
        zero_copy: bool,
    ) -> Self {
        let details =
            SendDetails { packet_info: None, segment: None, transmit_time: None, zero_copy };
        Self::SendMessage { socket: FileId(socket), buf, to, details }
    }
}

fn borrowed(descriptor: &OwnedDescriptor) -> BorrowedDescriptor<'_> {
    core::cfg_select! {
        windows => { descriptor.as_handle() }
        _ => { std::os::fd::AsFd::as_fd(descriptor) }
    }
}

/// The address for an operation of a chain, which cannot borrow the one of a Unix socket.
const fn lasting(name: &SocketName) -> Result<SocketAddress<'static>, Error> {
    match name {
        SocketName::Ip(address) => Ok(SocketAddress::Ip(*address)),
        #[cfg(any(target_os = "linux", target_vendor = "apple"))]
        SocketName::Vsock(address) => Ok(SocketAddress::Vsock(*address)),
        _ => Err(Error::new(ErrorKind::Unsupported)),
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

impl<'env, 'r> Owner<'_, 'env, 'r> {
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
            SocketOperation::Stream { kind, file, credit } => {
                self.submit_stream(kind, file, credit, tag)
            }
            SocketOperation::Listen(socket, backlog) => self.listen(socket, backlog, tag),
            SocketOperation::SendFiles { socket, marker, files } => {
                self.send_files(socket, marker, &files, tag)
            }
            SocketOperation::ReceiveFiles(socket, most) => self.receive_files(socket, most, tag),
            SocketOperation::Bind(socket, name) => {
                let (target, address) = (self.target(socket)?, address(&name)?);
                self.start(SyscallOp::Bind { target, address }, tag)
            }
            SocketOperation::Connect(socket, name) => {
                let (target, address) = (self.target(socket)?, address(&name)?);
                self.start(SyscallOp::Connect { target, address }, tag)
            }
            operation @ (SocketOperation::Receive(..)
            | SocketOperation::Send(..)
            | SocketOperation::Shutdown(..)
            | SocketOperation::Poll(..)
            | SocketOperation::SendMessage { .. }
            | SocketOperation::SendZeroCopy(..)
            | SocketOperation::ReceiveFrom(..)
            | SocketOperation::ReceiveTransmitReport(..)
            | SocketOperation::SetOption(..)
            | SocketOperation::Resolve { .. }) => {
                let op = self.socket_op(operation)?;
                self.start(op, tag)
            }
        }
    }

    /// The operation of the engine, without any effect yet. `Unsupported` for one that needs more
    /// than its start: it brings or sends files, or is a stream.
    pub(super) fn socket_op(
        &mut self,
        operation: SocketOperation,
    ) -> Result<SyscallOp<'env, 'static, Buffers<'r>>, Error> {
        Ok(match operation {
            SocketOperation::Create { .. }
            | SocketOperation::Accept(_)
            | SocketOperation::Stream { .. }
            | SocketOperation::Listen(..)
            | SocketOperation::SendFiles { .. }
            | SocketOperation::ReceiveFiles(..) => return Err(Error::new(ErrorKind::Unsupported)),
            SocketOperation::Bind(socket, name) => {
                let (target, address) = (self.target(socket)?, lasting(&name)?);
                SyscallOp::Bind { target, address }
            }
            SocketOperation::Connect(socket, name) => {
                let (target, address) = (self.target(socket)?, lasting(&name)?);
                SyscallOp::Connect { target, address }
            }
            SocketOperation::Receive(socket, len) => {
                let (target, buf) = (self.target(socket)?, IoBuf::try_heap(len)?);
                SyscallOp::Recv { target, buf: buf.widen() }
            }
            SocketOperation::Send(socket, buf) => {
                let target = self.target(socket)?;
                SyscallOp::Send { target, buf: buf.widen() }
            }
            SocketOperation::Shutdown(socket, how) => {
                let target = self.target(socket)?;
                SyscallOp::Shutdown { target, how }
            }
            SocketOperation::Poll(file, interest) => {
                let target = self.target(file)?;
                SyscallOp::PollReady { target, interest }
            }
            SocketOperation::SendMessage { socket, buf, to: destination, details } => {
                let target = self.target(socket)?;
                // An empty datagram has no buffer.
                let bufs = Some(buf).filter(|buf| !buf.is_empty()).map(IoBuf::widen);
                let bufs = bufs.into_iter().collect();
                let SendDetails { packet_info, segment, transmit_time, zero_copy } = details;
                let segmentation =
                    segment.map_or(SendSegmentation::Socket, SendSegmentation::Offload);
                if zero_copy {
                    SyscallOp::SendMsgZeroCopy {
                        target,
                        bufs,
                        destination,
                        packet_info,
                        segmentation,
                        transmit_time,
                    }
                } else {
                    SyscallOp::SendMsg {
                        target,
                        bufs,
                        destination,
                        packet_info,
                        segmentation,
                        transmit_time,
                    }
                }
            }
            SocketOperation::SendZeroCopy(socket, buf) => {
                let target = self.target(socket)?;
                SyscallOp::SendZeroCopy { target, buf: buf.widen() }
            }
            SocketOperation::ReceiveFrom(socket, len) => {
                let target = self.target(socket)?;
                let bufs = core::iter::once(IoBuf::try_heap(len)?.widen()).collect();
                // Redox has no packet info.
                let control = if cfg!(target_os = "redox") {
                    ReceiveControl::Ignore
                } else {
                    ReceiveControl::PacketInfo
                };
                SyscallOp::RecvMsg { target, bufs, control }
            }
            SocketOperation::ReceiveTransmitReport(socket) => {
                let target = self.target(socket)?;
                let bufs = core::iter::once(IoBuf::try_heap(1)?.widen()).collect();
                SyscallOp::RecvMsg { target, bufs, control: ReceiveControl::TransmitTimestamps }
            }
            SocketOperation::SetOption(socket, option) => {
                let target = self.target(socket)?;
                SyscallOp::SetOption { target, option }
            }
            SocketOperation::Resolve { host, port, family } => {
                let buf = AddrBuf::try_new()?;
                SyscallOp::ResolveDns { host, port, family, buf }
            }
        })
    }

    #[cfg(windows)]
    #[expect(clippy::unused_self, clippy::needless_pass_by_ref_mut, reason = "as on Unix")]
    const fn send_files(
        &mut self,
        _: FileId,
        _: u8,
        _: &[FileId],
        _: u64,
    ) -> Result<OperationId, Error> {
        // It needs a handle of the peer's process.
        Err(Error::new(ErrorKind::Unsupported))
    }

    #[cfg(windows)]
    #[expect(clippy::unused_self, clippy::needless_pass_by_ref_mut, reason = "as on Unix")]
    const fn receive_files(&mut self, _: FileId, _: usize, _: u64) -> Result<OperationId, Error> {
        // The peer chooses the handle numbers, for which nobody here can vouch.
        Err(Error::new(ErrorKind::Unsupported))
    }

    #[cfg(unix)]
    fn send_files(
        &mut self,
        socket: FileId,
        marker: u8,
        files: &[FileId],
        tag: u64,
    ) -> Result<OperationId, Error> {
        let target = self.target(socket)?;
        let mut handles = HandleList::new();
        for &file in files {
            let file = self.file(file)?.id();
            let copy = self.engine.duplicate(file)?;
            handles.push(copy).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        }
        let transfer = HandleTransfer::Copy;
        self.start(SyscallOp::SendHandles { target, marker, transfer, handles }, tag)
    }

    #[cfg(unix)]
    fn receive_files(
        &mut self,
        socket: FileId,
        most: usize,
        tag: u64,
    ) -> Result<OperationId, Error> {
        if !(1..=MAX_HANDLES).contains(&most) {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        let target = self.target(socket)?;
        let (mut places, buf) = (crate::fallible::list(most)?, HandleBuf::try_new()?);
        let reserved = (0..most).try_for_each(|_| {
            places.push(self.reserve()?);
            Ok(())
        });
        let started =
            reserved.and_then(|()| self.start(SyscallOp::RecvHandles { target, buf }, tag));
        match started {
            Ok(id) => {
                if let Some(Some(entry)) = self.pending.get_mut(slot(id)) {
                    entry.files = places;
                }
                Ok(id)
            }
            Err(error) => {
                self.give_back(places);
                Err(error)
            }
        }
    }

    /// Put the files of a message into their reserved places. If one of them cannot be kept,
    /// none is, and the operation failed.
    pub(super) fn received(
        &mut self,
        mut places: Vec<FileId>,
        receipt: Option<HandleReceipt>,
        outcome: &mut TerminalOutcome,
    ) -> Output {
        let too_many = Error::new(ErrorKind::LimitReached);
        let kept = match receipt {
            Some(HandleReceipt::Message { marker, handles }) if handles.len() <= places.len() => {
                self.give_back(places.drain(handles.len()..));
                let mut pairs = places.iter().zip(handles);
                pairs
                    .try_for_each(|(&place, handle)| self.keep_file(place, handle))
                    .map(|()| Some(marker))
            }
            Some(HandleReceipt::Message { .. } | HandleReceipt::Truncated { .. }) => Err(too_many),
            Some(HandleReceipt::NoMarker) => {
                self.give_back(places.drain(..));
                Ok(None)
            }
            None => {
                // It did not complete.
                self.give_back(places);
                return Output::None;
            }
        };
        match kept {
            Ok(marker) => Output::Files { marker, files: places },
            Err(error) => {
                self.give_back(places);
                *outcome = TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain };
                Output::None
            }
        }
    }

    fn keep_file(&mut self, place: FileId, file: OwnedDescriptor) -> Result<(), Error> {
        let resource = self.engine.register(file).map_err(|(error, _)| error)?;
        self.place(place)?.state = PlaceState::Open(resource);
        Ok(())
    }

    /// Free places that were reserved, and close what is in them.
    fn give_back(&mut self, places: impl IntoIterator<Item = FileId>) {
        for place in places {
            // A file in it was registered just now, and nothing uses it.
            if self.detach(place).is_err()
                && let Ok(place) = self.place(place)
            {
                place.free();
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
            other @ (PlaceState::Free
            | PlaceState::Reserved
            | PlaceState::Open(_)
            | PlaceState::Child(_)
            | PlaceState::Waiting) => {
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
