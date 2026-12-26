//! TCP, UDP and Unix-domain sockets on a [`Handle`].
//!
//! A clone of a socket is the same socket, so that one task can read while
//! another writes. It closes once its last clone is gone and the operations on
//! it have ended. How dropped futures and a full engine behave:
//! [`task::io`](super::io).
//!
//! The std sockets that `from_std` takes have options, such as a backlog, that
//! the constructors here leave alone. `from_std` gives a socket back if it
//! refuses it.

#[cfg(any(target_os = "linux", bsd_dstaddr, target_os = "macos", event_ports))]
use alloc::sync::Arc;
use core::fmt;
use core::future::{Future, poll_fn};
use core::net::SocketAddr;
use core::pin::Pin;
use core::task::{Context, Poll, ready};
use std::net::Shutdown;
#[cfg(any(target_os = "linux", bsd_dstaddr, target_os = "macos", event_ports))]
use std::os::fd::AsFd as _;
use std::path::Path;
use std::sync::mpsc::sync_channel;

use super::handle::{Attaching, Descriptor, Handle, Place, Submission};
use super::io::{
    ByteSink, ByteSource, Chunks, Failure, Sealed, Transfer, check, finish, mismatched, refusal,
};
use crate::buf::{Heap, IoBuf, IoBufs};
use crate::error::{Error, ErrorKind};
use crate::net::{
    ReceiveControl, ReceivedMessage, SendSegmentation, SocketAddress, SocketName, UnixAddress,
};
#[cfg(any(target_os = "linux", bsd_dstaddr, target_os = "macos", event_ports))]
use crate::op::PollInterest;
use crate::op::{Done, OwnedDescriptor, SocketDomain, SocketType, SyscallOp, TargetDescriptor};
use crate::options::SocketOption;
use crate::resource::ResourceKind;
use crate::state::{Completed, Unsubmitted};
use crate::sys::NameSide;

fn name(socket: &OwnedDescriptor, side: NameSide) -> Result<SocketName, Error> {
    let borrowed = core::cfg_select! {
        unix => { std::os::fd::AsFd::as_fd(socket) }
        windows => { socket.as_handle() }
    };
    crate::sys::os::socket_name(borrowed, side)
}

const fn ip(name: SocketName) -> Result<SocketAddr, Error> {
    let SocketName::Ip(address) = name else {
        return Err(Error::new(ErrorKind::InvalidInput));
    };
    Ok(address)
}

/// A registered socket and the engine it belongs to.
#[derive(Debug, Clone)]
struct Socket {
    handle: Handle,
    descriptor: Descriptor,
}

impl Socket {
    async fn attach(
        handle: &Handle,
        socket: OwnedDescriptor,
        kind: ResourceKind,
    ) -> Result<Self, (Error, OwnedDescriptor)> {
        let place = match handle.place() {
            Ok(place) => place,
            Err(error) => return Err((error, socket)),
        };
        let descriptor = place.attach(socket, Some(kind)).await?;
        Ok(Self { handle: handle.clone(), descriptor })
    }

    fn receive(&self, buf: IoBuf<Heap, Unsubmitted>) -> Transfer {
        let target = [self.descriptor.clone()];
        Transfer::read(self.handle.submit_with(target, buf, |buf, engine, [target]| {
            engine.queue(SyscallOp::Recv { target, buf })
        }))
    }

    fn send(&self, buf: IoBuf<Heap, Unsubmitted>) -> Transfer {
        let target = [self.descriptor.clone()];
        Transfer::write(self.handle.submit_with(target, buf, |buf, engine, [target]| {
            engine.queue(SyscallOp::Send { target, buf })
        }))
    }

    fn shutdown(&self, how: Shutdown) -> Result<Submission, (Error, Shutdown)> {
        self.handle.submit_with([self.descriptor.clone()], how, |how, engine, [target]| {
            engine.queue(SyscallOp::Shutdown { target, how })
        })
    }

    async fn set_option(&self, option: SocketOption) -> Result<(), Failure> {
        let target = [self.descriptor.clone()];
        finish(self.handle.submit_with(target, option, |option, engine, [target]| {
            engine.queue(SyscallOp::SetOption { target, option })
        }))
        .await
        .map(drop)
    }

    async fn connect<A: Send + 'static>(
        &self,
        address: A,
        borrow: fn(&A) -> SocketAddress<'_>,
    ) -> Result<(), Failure> {
        let target = [self.descriptor.clone()];
        finish(self.handle.submit_with(target, address, move |address, engine, [target]| {
            engine.submit(SyscallOp::Connect { target, address: borrow(&address) })
        }))
        .await
        .map(drop)
    }

    /// Asks the engine, which owns the socket. A duplicate would not do: on
    /// Windows it does not learn what a connect has bound the socket to.
    async fn local_name(&self) -> Result<SocketName, Failure> {
        let (answer, answered) = sync_channel(1);
        let target = [self.descriptor.clone()];
        let asked = self.handle.submit_with(target, answer, |answer, engine, [target]| {
            // It has room for the one answer.
            answer.try_send(engine.local_address(target)).ok();
            engine.nothing()
        });
        finish(asked).await?;
        answered.try_recv().map_err(|_| mismatched())?.map_err(Failure::refused)
    }

    /// A new stream socket, not registered.
    async fn create(handle: &Handle, domain: SocketDomain) -> Result<OwnedDescriptor, Failure> {
        let created = handle.submit_with([], domain, |domain, engine, []| {
            engine.queue(SyscallOp::Socket { domain, kind: SocketType::Stream, setup: None })
        });
        let Done::Socket(Some(socket)) = finish(created).await? else { return Err(mismatched()) };
        Ok(socket)
    }

    /// A new socket, connected, and the name it got.
    async fn connected<A: Send + 'static>(
        handle: &Handle,
        domain: SocketDomain,
        address: A,
        borrow: fn(&A) -> SocketAddress<'_>,
    ) -> Result<(Self, SocketName), Failure> {
        let place = handle.place().map_err(Failure::refused)?;
        let socket = Self::create(handle, domain).await?;
        let attached = place.attach(socket, Some(ResourceKind::Sequential)).await;
        let descriptor = attached.map_err(|(error, _socket)| Failure::refused(error))?;
        let socket = Self { handle: handle.clone(), descriptor };
        socket.connect(address, borrow).await?;
        let local = socket.local_name().await?;
        Ok((socket, local))
    }
}

/// A connection as an accept leaves it.
#[derive(Debug)]
struct Accepted {
    socket: Socket,
    local: SocketName,
    peer: SocketName,
}

#[derive(Debug)]
enum Step {
    Accepting(Submission, Option<Place>),
    Attaching(Attaching, SocketName, SocketName),
    Refused(Option<Failure>),
}

/// An accept, up to the registered connection.
#[derive(Debug)]
struct Accept {
    handle: Handle,
    step: Step,
}

impl Accept {
    fn new(listener: &Socket) -> Self {
        let handle = listener.handle.clone();
        // Without a place for the connection it is better not accepted.
        let started = handle.place().and_then(|place| {
            handle
                .submit_with([listener.descriptor.clone()], (), |(), engine, [target]| {
                    engine.queue(SyscallOp::Accept { target, setup: None })
                })
                .map(|submission| Step::Accepting(submission, Some(place)))
                .map_err(|(error, ())| error)
        });
        let step = started.unwrap_or_else(|error| Step::Refused(Some(Failure::refused(error))));
        Self { handle, step }
    }
}

/// Registers the connection that an accept returned.
fn accepted(done: Done<Heap>, place: Option<Place>) -> Result<Step, Failure> {
    let (Done::Accept(Some(socket)), Some(place)) = (done, place) else {
        return Err(mismatched());
    };
    // The other end may be gone already.
    let local = name(&socket, NameSide::Local).map_err(Failure::refused)?;
    let peer = name(&socket, NameSide::Peer).map_err(Failure::refused)?;
    Ok(Step::Attaching(place.attach(socket, Some(ResourceKind::Sequential)), local, peer))
}

impl Future for Accept {
    type Output = Result<Accepted, Failure>;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        loop {
            let next = match &mut self.step {
                Step::Accepting(submission, place) => {
                    let (_, done) = check(ready!(Pin::new(submission).poll(context)))?;
                    accepted(done, place.take())?
                }
                Step::Attaching(attaching, local, peer) => {
                    let (local, peer) = (*local, *peer);
                    let descriptor = ready!(Pin::new(attaching).poll(context))
                        .map_err(|(error, _socket)| Failure::refused(error))?;
                    let socket = Socket { handle: self.handle.clone(), descriptor };
                    return Poll::Ready(Ok(Accepted { socket, local, peer }));
                }
                Step::Refused(failure) => return Poll::Ready(Err(refusal(failure))),
            };
            self.step = next;
        }
    }
}

/// The connections to a listener, one after the other. With the feature
/// `futures` it is a `futures_core::Stream`.
#[must_use = "it accepts only when asked for the next connection"]
pub struct Incoming<S> {
    listener: Socket,
    /// Kept between two polls, so that no connection is lost.
    accepting: Option<Accept>,
    wrap: fn(Accepted) -> Result<S, Error>,
    ended: bool,
}

impl<S> fmt::Debug for Incoming<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Incoming").field("listener", &self.listener).finish_non_exhaustive()
    }
}

impl<S> Incoming<S> {
    const fn new(listener: Socket, wrap: fn(Accepted) -> Result<S, Error>) -> Self {
        Self { listener, accepting: None, wrap, ended: false }
    }

    /// The next connection. `None` after the engine has ended. After another
    /// error the next call accepts again.
    ///
    /// Dropping the future loses no connection.
    ///
    /// # Errors
    ///
    /// Those of [`TcpListener::accept`].
    pub async fn next(&mut self) -> Option<Result<S, Failure>> {
        poll_fn(|context| self.poll_connection(context)).await
    }

    pub(super) fn poll_connection(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<S, Failure>>> {
        if self.ended {
            return Poll::Ready(None);
        }
        let mut accepting = self.accepting.take().unwrap_or_else(|| Accept::new(&self.listener));
        let Poll::Ready(accepted) = Pin::new(&mut accepting).poll(context) else {
            self.accepting = Some(accepting);
            return Poll::Pending;
        };
        // Nothing here cancels an accept but the end of the engine.
        self.ended =
            accepted.as_ref().is_err_and(|failure| failure.error.kind() == ErrorKind::Canceled);
        Poll::Ready(Some(accepted.and_then(|new| (self.wrap)(new).map_err(Failure::refused))))
    }
}

/// A TCP socket that accepts connections.
#[derive(Debug, Clone)]
pub struct TcpListener {
    socket: Socket,
    local: SocketAddr,
}

impl TcpListener {
    /// Binds and listens as [`std::net::TcpListener::bind`] does.
    ///
    /// # Errors
    ///
    /// The system's error, or those of [`Handle::attach`].
    pub async fn bind(handle: &Handle, address: SocketAddr) -> Result<Self, Error> {
        let listener = std::net::TcpListener::bind(address)?;
        Self::from_std(handle, listener).await.map_err(|(error, _listener)| error)
    }

    /// Hands a listener to the engine.
    ///
    /// # Errors
    ///
    /// Gives the listener back with the errors of [`Handle::attach`], or with
    /// [`ErrorKind::InvalidInput`] if it does not listen on an IP address.
    pub async fn from_std(
        handle: &Handle,
        listener: std::net::TcpListener,
    ) -> Result<Self, (Error, OwnedDescriptor)> {
        let listener = OwnedDescriptor::from(listener);
        let local = match name(&listener, NameSide::Local).and_then(ip) {
            Ok(local) => local,
            Err(error) => return Err((error, listener)),
        };
        Ok(Self { socket: Socket::attach(handle, listener, ResourceKind::Listener).await?, local })
    }

    /// The address it listens on.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Accepts one connection. [`TcpStream::peer_addr`] tells from whom.
    ///
    /// Dropping the future can close a connection that was just accepted.
    /// [`incoming`](Self::incoming) does not.
    ///
    /// # Errors
    ///
    /// The system's error, also that of a connection which ended before it was
    /// accepted. Before anything is accepted, [`ErrorKind::Busy`] and
    /// [`ErrorKind::LimitReached`] if the engine has no place for the
    /// operation or the connection.
    pub async fn accept(&self) -> Result<TcpStream, Failure> {
        let accepted = Accept::new(&self.socket).await?;
        TcpStream::accepted(accepted).map_err(Failure::refused)
    }

    /// All connections from now on.
    pub fn incoming(&self) -> Incoming<TcpStream> {
        Incoming::new(self.socket.clone(), TcpStream::accepted)
    }
}

/// The methods of connected byte streams.
macro_rules! connection {
    ($name:ident) => {
        impl $name {
            /// Receives up to the capacity of `buf`. No bytes mean that the
            /// peer sends no more.
            pub fn read(&self, buf: IoBuf<Heap, Unsubmitted>) -> Transfer {
                self.socket.receive(buf)
            }

            /// Sends the filled part of `buf`, or its beginning.
            pub fn write(&self, buf: IoBuf<Heap, Unsubmitted>) -> Transfer {
                self.socket.send(buf)
            }

            /// Sends all of the filled part of `buf`.
            ///
            /// # Errors
            ///
            /// Those of [`ByteSink::write_all_to`].
            pub async fn write_all(
                &self,
                buf: IoBuf<Heap, Unsubmitted>,
            ) -> Result<IoBuf<Heap, Completed>, Failure> {
                self.write_all_to(0, buf).await
            }

            /// Ends one or both directions of the connection.
            ///
            /// # Errors
            ///
            /// The system's error, or [`ErrorKind::Busy`]
            /// if the engine is full.
            pub async fn shutdown(&self, how: Shutdown) -> Result<(), Failure> {
                finish(self.socket.shutdown(how)).await.map(drop)
            }

            /// Sets an option.
            ///
            /// # Errors
            ///
            /// The system's error, [`ErrorKind::Busy`]
            /// if the engine is full, and
            /// [`ErrorKind::Unsupported`] on
            /// illumos and Solaris.
            pub async fn set_option(&self, option: SocketOption) -> Result<(), Failure> {
                self.socket.set_option(option).await
            }
        }

        impl Sealed for $name {
            #[cfg(any(feature = "futures", feature = "tokio"))]
            fn end_writes(&self) -> Option<Result<crate::task::Submission, Error>> {
                Some(self.socket.shutdown(Shutdown::Write).map_err(|(error, _how)| error))
            }
        }

        impl ByteSource for $name {
            fn read_from(&self, _position: u64, buf: IoBuf<Heap, Unsubmitted>) -> Transfer {
                self.read(buf)
            }
        }

        impl ByteSink for $name {
            fn write_to(&self, _position: u64, buf: IoBuf<Heap, Unsubmitted>) -> Transfer {
                self.write(buf)
            }
        }
    };
}

/// A TCP connection.
#[derive(Debug, Clone)]
pub struct TcpStream {
    socket: Socket,
    local: SocketAddr,
    peer: SocketAddr,
}

connection!(TcpStream);

impl TcpStream {
    /// Connects to `address`. [`Handle::timeout`] limits how long it takes.
    ///
    /// # Errors
    ///
    /// The system's error. Before a connection is tried, [`ErrorKind::Busy`]
    /// and [`ErrorKind::LimitReached`] if the engine has no place for the
    /// operation or the socket.
    pub async fn connect(handle: &Handle, address: SocketAddr) -> Result<Self, Failure> {
        let domain = if address.is_ipv4() { SocketDomain::Ipv4 } else { SocketDomain::Ipv6 };
        let (socket, local) =
            Socket::connected(handle, domain, address, |&address| address.into()).await?;
        Ok(Self { socket, local: ip(local).map_err(Failure::refused)?, peer: address })
    }

    /// Hands a connected socket to the engine.
    ///
    /// # Errors
    ///
    /// Gives the socket back with the errors of [`Handle::attach`], or with
    /// [`ErrorKind::NotConnected`].
    pub async fn from_std(
        handle: &Handle,
        stream: std::net::TcpStream,
    ) -> Result<Self, (Error, OwnedDescriptor)> {
        let stream = OwnedDescriptor::from(stream);
        let names = name(&stream, NameSide::Local)
            .and_then(ip)
            .and_then(|local| Ok((local, name(&stream, NameSide::Peer).and_then(ip)?)));
        let (local, peer) = match names {
            Ok(names) => names,
            Err(error) => return Err((error, stream)),
        };
        let socket = Socket::attach(handle, stream, ResourceKind::Sequential).await?;
        Ok(Self { socket, local, peer })
    }

    fn accepted(accepted: Accepted) -> Result<Self, Error> {
        let Accepted { socket, local, peer } = accepted;
        Ok(Self { socket, local: ip(local)?, peer: ip(peer)? })
    }

    /// The address of this end.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// The address of the other end.
    #[must_use]
    pub const fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    /// What the peer sends, up to `capacity` bytes at a time.
    pub fn received(&self, capacity: usize) -> Chunks<Self> {
        self.clone().chunks(capacity)
    }
}

/// A received datagram.
#[derive(Debug)]
pub struct Datagram {
    /// Its payload is the filled part.
    pub buf: IoBuf<Heap, Completed>,
    /// Its sender, and whether the buffer was too small for it.
    pub message: ReceivedMessage,
}

/// The future of [`UdpSocket::receive`].
#[derive(Debug)]
#[must_use = "dropping it asks to cancel the operation"]
pub struct Receiving(Result<Submission, Option<Failure>>);

impl Future for Receiving {
    type Output = Result<Datagram, Failure>;

    /// # Panics
    ///
    /// If it is polled after it was ready.
    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let submission = match &mut self.0 {
            Ok(submission) => submission,
            Err(failure) => return Poll::Ready(Err(refusal(failure))),
        };
        let (_, done) = check(ready!(Pin::new(submission).poll(context)))?;
        let Done::RecvMsg { mut bufs, message: Some(message) } = done else {
            return Poll::Ready(Err(mismatched()));
        };
        let datagram = bufs.pop().map(|buf| Datagram { buf, message });
        Poll::Ready(datagram.ok_or_else(mismatched))
    }
}

const fn message<'e, 'fd>(
    target: TargetDescriptor<'e, 'fd>,
    bufs: IoBufs<Heap, Unsubmitted>,
    destination: Option<SocketAddr>,
) -> SyscallOp<'e, 'fd, Heap> {
    SyscallOp::SendMsg {
        target,
        bufs,
        destination,
        packet_info: None,
        segmentation: SendSegmentation::Socket,
        transmit_time: None,
    }
}

/// A UDP socket.
#[derive(Debug, Clone)]
pub struct UdpSocket {
    socket: Socket,
    local: SocketAddr,
}

impl UdpSocket {
    /// Binds as [`std::net::UdpSocket::bind`] does.
    ///
    /// # Errors
    ///
    /// The system's error, or those of [`Handle::attach`].
    pub async fn bind(handle: &Handle, address: SocketAddr) -> Result<Self, Error> {
        let socket = std::net::UdpSocket::bind(address)?;
        Self::from_std(handle, socket).await.map_err(|(error, _socket)| error)
    }

    /// Hands a socket to the engine. Connect it first to use
    /// [`send`](Self::send).
    ///
    /// # Errors
    ///
    /// Gives the socket back with the errors of [`Handle::attach`].
    pub async fn from_std(
        handle: &Handle,
        socket: std::net::UdpSocket,
    ) -> Result<Self, (Error, OwnedDescriptor)> {
        let socket = OwnedDescriptor::from(socket);
        let local = match name(&socket, NameSide::Local).and_then(ip) {
            Ok(local) => local,
            Err(error) => return Err((error, socket)),
        };
        Ok(Self { socket: Socket::attach(handle, socket, ResourceKind::Datagram).await?, local })
    }

    /// The address it is bound to.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Sends the filled part of `buf` to `destination` as one datagram.
    pub fn send_to(&self, buf: IoBuf<Heap, Unsubmitted>, destination: SocketAddr) -> Transfer {
        self.send_message(buf, Some(destination))
    }

    /// Sends the filled part of `buf` to the address the socket is connected
    /// to, as one datagram.
    pub fn send(&self, buf: IoBuf<Heap, Unsubmitted>) -> Transfer {
        self.send_message(buf, None)
    }

    fn send_message(
        &self,
        buf: IoBuf<Heap, Unsubmitted>,
        destination: Option<SocketAddr>,
    ) -> Transfer {
        let target = [self.socket.descriptor.clone()];
        if buf.is_empty() {
            // The operation takes no empty buffer.
            let sent = self.socket.handle.submit_with(target, (), move |(), engine, [target]| {
                engine.queue(message(target, IoBufs::new(), destination))
            });
            return Transfer::empty(sent, buf);
        }
        Transfer::write(self.socket.handle.submit_with(
            target,
            buf,
            move |buf, engine, [target]| {
                engine.queue(message(target, IoBufs::from(buf), destination))
            },
        ))
    }

    /// Receives one datagram into `buf`. What does not fit is lost, as
    /// [`ReceivedMessage::payload_truncated`] tells.
    pub fn receive(&self, buf: IoBuf<Heap, Unsubmitted>) -> Receiving {
        let target = [self.socket.descriptor.clone()];
        let received = self.socket.handle.submit_with(target, buf, |buf, engine, [target]| {
            engine.queue(SyscallOp::RecvMsg {
                target,
                bufs: IoBufs::from(buf),
                control: ReceiveControl::Ignore,
            })
        });
        Receiving(received.map_err(|(error, buf)| {
            let mut failure = Failure::refused(error);
            failure.buf = Some(buf.unread());
            Some(failure)
        }))
    }

    /// All datagrams from now on, each in a buffer of `capacity` bytes.
    pub fn datagrams(&self, capacity: usize) -> Datagrams {
        Datagrams { socket: self.clone(), capacity, receiving: None, ended: false }
    }

    /// Sets an option.
    ///
    /// # Errors
    ///
    /// The system's error, [`ErrorKind::Busy`] if the engine is full, and
    /// [`ErrorKind::Unsupported`] on illumos and Solaris.
    pub async fn set_option(&self, option: SocketOption) -> Result<(), Failure> {
        self.socket.set_option(option).await
    }
}

/// The [`datagrams`](UdpSocket::datagrams) of a socket. With the feature
/// `futures` it is a `futures_core::Stream`.
#[derive(Debug)]
#[must_use = "it receives only when asked for the next datagram"]
pub struct Datagrams {
    socket: UdpSocket,
    capacity: usize,
    /// Kept between two polls, so that no datagram is lost.
    receiving: Option<Receiving>,
    ended: bool,
}

impl Datagrams {
    /// The next datagram. `None` after the engine has ended. After another
    /// error, such as the report that nobody took an earlier datagram, the
    /// next call receives again.
    ///
    /// Dropping the future loses no datagram.
    ///
    /// # Errors
    ///
    /// Those of [`UdpSocket::receive`], and [`ErrorKind::OutOfMemory`] without
    /// memory for a buffer.
    pub async fn next(&mut self) -> Option<Result<Datagram, Failure>> {
        poll_fn(|context| self.poll_datagram(context)).await
    }

    pub(super) fn poll_datagram(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Datagram, Failure>>> {
        if self.ended {
            return Poll::Ready(None);
        }
        let mut receiving = match self.receiving.take() {
            Some(receiving) => receiving,
            None => match IoBuf::try_heap(self.capacity) {
                Ok(buf) => self.socket.receive(buf),
                Err(error) => return Poll::Ready(Some(Err(Failure::refused(error)))),
            },
        };
        let Poll::Ready(received) = Pin::new(&mut receiving).poll(context) else {
            self.receiving = Some(receiving);
            return Poll::Pending;
        };
        // Nothing here cancels a receive but the end of the engine.
        self.ended =
            received.as_ref().is_err_and(|failure| failure.error.kind() == ErrorKind::Canceled);
        Poll::Ready(Some(received))
    }
}

/// A Unix-domain stream socket that accepts connections.
#[derive(Debug, Clone)]
pub struct UnixListener {
    socket: Socket,
    local: SocketName,
}

impl UnixListener {
    /// Creates the socket file `path` and listens, as
    /// `std::os::unix::net::UnixListener::bind` does. The file stays
    /// after the listener is closed.
    ///
    /// The calling thread looks up the path, which can take long on a
    /// network file system.
    ///
    /// # Errors
    ///
    /// The system's error, or those of [`Handle::attach`].
    pub async fn bind(handle: &Handle, path: &Path) -> Result<Self, Error> {
        #[cfg(unix)]
        let listener = std::os::unix::net::UnixListener::bind(path)?.into();
        #[cfg(windows)]
        let listener = {
            use windows_sys::Win32::Networking::WinSock::SOMAXCONN;
            let address = UnixAddress::path(path)?;
            let listener = Socket::create(handle, SocketDomain::Unix).await?;
            crate::sys::os::bind_unix(listener.as_handle(), &address)?;
            crate::sys::os::listen(listener.as_handle(), SOMAXCONN)?;
            listener
        };
        Self::from_owned(handle, listener).await.map_err(|(error, _listener)| error)
    }

    /// Hands a listener to the engine.
    ///
    /// # Errors
    ///
    /// Gives the listener back with the errors of [`Handle::attach`].
    #[cfg(unix)]
    pub async fn from_std(
        handle: &Handle,
        listener: std::os::unix::net::UnixListener,
    ) -> Result<Self, (Error, OwnedDescriptor)> {
        Self::from_owned(handle, listener.into()).await
    }

    async fn from_owned(
        handle: &Handle,
        listener: OwnedDescriptor,
    ) -> Result<Self, (Error, OwnedDescriptor)> {
        let local = match name(&listener, NameSide::Local) {
            Ok(local) => local,
            Err(error) => return Err((error, listener)),
        };
        let socket = Socket::attach(handle, listener, ResourceKind::Listener).await?;
        Ok(Self { socket, local })
    }

    /// The path or abstract name it listens on.
    #[must_use]
    pub const fn local_addr(&self) -> SocketName {
        self.local
    }

    /// Accepts one connection, as
    /// [`TcpListener::accept`] does.
    ///
    /// # Errors
    ///
    /// Those of [`TcpListener::accept`].
    pub async fn accept(&self) -> Result<UnixStream, Failure> {
        let accepted = Accept::new(&self.socket).await?;
        UnixStream::accepted(accepted).map_err(Failure::refused)
    }

    /// All connections from now on.
    pub fn incoming(&self) -> Incoming<UnixStream> {
        Incoming::new(self.socket.clone(), UnixStream::accepted)
    }
}

/// A Unix-domain stream connection.
#[derive(Debug, Clone)]
pub struct UnixStream {
    socket: Socket,
    local: SocketName,
    peer: SocketName,
}

connection!(UnixStream);

impl UnixStream {
    /// Connects to `address`.
    ///
    /// # Errors
    ///
    /// Those of [`TcpStream::connect`].
    /// [`ErrorKind::Unsupported`]
    /// for a path, unless the engine runs with
    /// [`Quirks::UNIX_PATH_CONNECT_MAY_BLOCK`](crate::quirks::Quirks::UNIX_PATH_CONNECT_MAY_BLOCK).
    pub async fn connect(handle: &Handle, address: UnixAddress) -> Result<Self, Failure> {
        let (socket, local) =
            Socket::connected(handle, SocketDomain::Unix, address, |address| address.into())
                .await?;
        Ok(Self { socket, local, peer: SocketName::Unix(address) })
    }

    /// Two connected sockets.
    ///
    /// Windows has no call for it. There the calling thread binds a listener
    /// to a file with a random name in [`std::env::temp_dir`], and removes the
    /// file once the two are connected. Their names tell that path.
    ///
    /// # Errors
    ///
    /// The system's error, or those of [`Handle::attach`]. On Windows
    /// [`ErrorKind::PermissionDenied`] if another process took one of the ends,
    /// and [`ErrorKind::InvalidInput`] if the path is too long for an address.
    pub async fn pair(handle: &Handle) -> Result<(Self, Self), Error> {
        #[cfg(unix)]
        let (one, other) = {
            let (one, other) = std::os::unix::net::UnixStream::pair()?;
            (one.into(), other)
        };
        #[cfg(windows)]
        let (one, other) = {
            let create = || Socket::create(handle, SocketDomain::Unix);
            let (listener, one) = (create().await?, create().await?);
            let other = crate::sys::os::connect_pair(listener.as_handle(), one.as_handle())?;
            (one, other)
        };
        let one = Self::from_owned(handle, one).await.map_err(|(error, _socket)| error)?;
        let other =
            Self::from_owned(handle, other.into()).await.map_err(|(error, _socket)| error)?;
        Ok((one, other))
    }

    /// Hands a connected socket to the engine.
    ///
    /// # Errors
    ///
    /// Gives the socket back with the errors of [`Handle::attach`], or
    /// with [`ErrorKind::NotConnected`].
    #[cfg(unix)]
    pub async fn from_std(
        handle: &Handle,
        stream: std::os::unix::net::UnixStream,
    ) -> Result<Self, (Error, OwnedDescriptor)> {
        Self::from_owned(handle, stream.into()).await
    }

    async fn from_owned(
        handle: &Handle,
        stream: OwnedDescriptor,
    ) -> Result<Self, (Error, OwnedDescriptor)> {
        let names = name(&stream, NameSide::Local)
            .and_then(|local| Ok((local, name(&stream, NameSide::Peer)?)));
        let (local, peer) = match names {
            Ok(names) => names,
            Err(error) => return Err((error, stream)),
        };
        let socket = Socket::attach(handle, stream, ResourceKind::Sequential).await?;
        Ok(Self { socket, local, peer })
    }

    #[expect(clippy::unnecessary_wraps, reason = "of one type with TCP, which can fail")]
    fn accepted(accepted: Accepted) -> Result<Self, Error> {
        let Accepted { socket, local, peer } = accepted;
        Ok(Self { socket, local, peer })
    }

    /// The name of this end.
    #[must_use]
    pub const fn local_addr(&self) -> SocketName {
        self.local
    }

    /// The name of the other end.
    #[must_use]
    pub const fn peer_addr(&self) -> SocketName {
        self.peer
    }

    /// What the peer sends, up to `capacity` bytes at a time.
    pub fn received(&self, capacity: usize) -> Chunks<Self> {
        self.clone().chunks(capacity)
    }
}

/// A connected Unix-domain datagram socket.
///
/// A datagram without a byte cannot be sent. One of a longer length than the
/// buffer it is received into loses the rest, which only `receive_from` tells.
/// Redox does not have that method.
#[cfg(unix)]
#[derive(Debug, Clone)]
pub struct UnixDatagram {
    socket: Socket,
    /// A duplicate for `receive_from`.
    #[cfg(any(target_os = "linux", bsd_dstaddr, target_os = "macos", event_ports))]
    own: Arc<std::os::unix::net::UnixDatagram>,
}

/// A datagram that a [`UnixDatagram`] received.
#[cfg(any(target_os = "linux", bsd_dstaddr, target_os = "macos", event_ports))]
#[derive(Debug)]
pub struct UnixReceived {
    /// Its payload is the filled part.
    pub buf: IoBuf<Heap, Completed>,
    /// The name of the socket that sent it. `None` if that was never bound,
    /// as the sockets of a [`pair`](UnixDatagram::pair).
    pub sender: Option<UnixAddress>,
    /// Whether the datagram was longer than the buffer, and lost the rest.
    pub is_cut: bool,
}

#[cfg(unix)]
impl UnixDatagram {
    /// Two connected sockets.
    ///
    /// # Errors
    ///
    /// The system's error, or those of [`Handle::attach`].
    pub async fn pair(handle: &Handle) -> Result<(Self, Self), Error> {
        let (one, other) = std::os::unix::net::UnixDatagram::pair()?;
        let one = Self::from_std(handle, one).await.map_err(|(error, _socket)| error)?;
        let other = Self::from_std(handle, other).await.map_err(|(error, _socket)| error)?;
        Ok((one, other))
    }

    /// Hands a socket to the engine. To send it must be connected, and to
    /// receive from a socket other than that of [`pair`](Self::pair) it must
    /// be bound.
    ///
    /// # Errors
    ///
    /// Gives the socket back with the errors of [`Handle::attach`], or with
    /// the system's if it cannot be duplicated.
    pub async fn from_std(
        handle: &Handle,
        socket: std::os::unix::net::UnixDatagram,
    ) -> Result<Self, (Error, OwnedDescriptor)> {
        #[cfg(any(target_os = "linux", bsd_dstaddr, target_os = "macos", event_ports))]
        let own = match socket.try_clone() {
            Ok(own) => Arc::new(own),
            Err(error) => return Err((error.into(), socket.into())),
        };
        let socket = Socket::attach(handle, socket.into(), ResourceKind::Datagram).await?;
        Ok(Self {
            socket,
            #[cfg(any(target_os = "linux", bsd_dstaddr, target_os = "macos", event_ports))]
            own,
        })
    }

    /// Sends the filled part of `buf` as one datagram.
    pub fn send(&self, buf: IoBuf<Heap, Unsubmitted>) -> Transfer {
        self.socket.send(buf)
    }

    /// Receives one datagram into `buf`, without descriptors that were sent along.
    pub fn receive(&self, buf: IoBuf<Heap, Unsubmitted>) -> Transfer {
        self.socket.receive(buf)
    }

    /// Receives as [`receive`](Self::receive) does, and tells the sender and
    /// whether the datagram was cut.
    ///
    /// The calling thread receives, and the engine waits if there is nothing
    /// yet. Dropping the future loses no datagram.
    ///
    /// # Errors
    ///
    /// The system's error, with the buffer. [`ErrorKind::InvalidInput`] if it
    /// has no room, and [`ErrorKind::Busy`] if the engine cannot wait now.
    #[cfg(any(target_os = "linux", bsd_dstaddr, target_os = "macos", event_ports))]
    pub async fn receive_from(
        &self,
        mut buf: IoBuf<Heap, Unsubmitted>,
    ) -> Result<UnixReceived, Failure> {
        let failed = |mut failure: Failure, buf: IoBuf<Heap, Unsubmitted>| {
            failure.buf = Some(buf.unread());
            failure
        };
        if buf.capacity() == 0 {
            return Err(failed(Failure::refused(Error::new(ErrorKind::InvalidInput)), buf));
        }
        loop {
            match crate::sys::os::message::receive_unix(self.own.as_fd(), &mut buf) {
                Ok((sender, is_cut)) => {
                    return Ok(UnixReceived { buf: buf.unsent(), sender, is_cut });
                }
                Err(rustix::io::Errno::AGAIN) => {}
                Err(error) => return Err(failed(Failure::refused(error.into()), buf)),
            }
            let target = [self.socket.descriptor.clone()];
            let ready = self.socket.handle.submit_with(target, (), |(), engine, [target]| {
                engine.queue(SyscallOp::PollReady { target, interest: PollInterest::IN })
            });
            if let Err(failure) = finish(ready).await {
                return Err(failed(failure, buf));
            }
        }
    }
}

#[cfg(all(test, any(target_os = "linux", kqueue, event_ports, windows), not(miri)))]
#[path = "../../tests/kernel/portable/task_net.rs"]
mod tests;
