//! Fixed-peer local sockets and paired pipes. I/O stays with the caller.

use std::time::Instant;

use super::{Carrier, Connection, ConnectionId, Frame, PACKET_LIMIT};
use crate::error::{Error, ErrorKind};

/// Wire contract for both directions of one local channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalMode {
    /// One packet per datagram, sequenced packet or pipe message.
    Record,
    /// Length-prefixed bytes. One writer owns the direction for the entire frame.
    Exclusive,
    /// Length-prefixed bytes. The channel guarantees an indivisible write
    /// up to this many bytes, including the two-byte prefix.
    Atomic(usize),
}

/// Boundary reported by the receiving transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalRead {
    /// Ordered bytes. Retain the suffix beyond the count returned by receive.
    Bytes,
    /// A complete record or the last part of a message.
    End,
    /// A message continues on the next read (Windows `ERROR_MORE_DATA`).
    More,
    /// A record lost bytes. Discard its accumulated prefix.
    Truncated,
}

const fn invalid() -> Error {
    Error::new(ErrorKind::InvalidInput)
}

/// Bounded local transport for one connected peer or validated incarnation.
///
/// The caller owns both directions and submits at most one read and one
/// write at a time. Copy outgoing bytes into owned I/O storage. Reap both
/// operations before replacing the channel. A cancellation with known
/// progress uses the same byte count as success. Drop the path on uncertain
/// progress, broken framing or peer replacement.
#[derive(Debug)]
pub struct Local<P> {
    carrier: Carrier<P>,
    mode: LocalMode,
    incoming: [u8; PACKET_LIMIT + 2],
    used: usize,
    ready: bool,
    outgoing: Option<Frame>,
    offset: usize,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Local<crate::net::VsockAddress> {
    /// Pin a connected VM stream or sequenced socket to its CID and port.
    /// Keep the same socket throughout. Drop this path on guest restart,
    /// even if the replacement guest receives the same CID. A Linux host's
    /// socket shows no sign of a restart until it writes.
    ///
    /// # Errors
    /// Returns the intact carrier on probe failure, unsupported socket type
    /// or peer mismatch. Leaves the socket and its blocking mode unchanged.
    #[expect(clippy::result_large_err, reason = "preserve a pending Initial on rejection")]
    pub fn vsock(
        carrier: Carrier<crate::net::VsockAddress>,
        socket: std::os::fd::BorrowedFd<'_>,
    ) -> Result<Self, Carrier<crate::net::VsockAddress>> {
        use crate::net::SocketName;
        use crate::sys::{NameSide, unix::socket_name};
        use rustix::net::{SocketType, sockopt};

        let mode = match sockopt::socket_type(socket) {
            Ok(SocketType::STREAM) => LocalMode::Exclusive,
            Ok(SocketType::SEQPACKET) => LocalMode::Record,
            _ => return Err(carrier),
        };
        match socket_name(socket, NameSide::Peer) {
            Ok(SocketName::Vsock(peer)) if &peer == carrier.peer() => Self::new(carrier, mode),
            _ => Err(carrier),
        }
    }
}

#[cfg(any(windows, target_os = "freebsd"))]
impl Local<crate::net::HyperVAddress> {
    /// Pin a connected Hyper-V stream to its peer. Keep the same socket
    /// throughout. Drop this path on guest restart: a VM keeps its GUID.
    ///
    /// A FreeBSD socket that was accepted reports its peer as
    /// [`PORT_UNKNOWN`](crate::net::HyperVAddress::PORT_UNKNOWN), which says
    /// only that the peer runs on the host.
    ///
    /// # Errors
    /// Returns the intact carrier if the socket has no matching peer.
    /// Leaves the socket and its blocking mode unchanged.
    #[expect(clippy::result_large_err, reason = "preserve a pending Initial on rejection")]
    pub fn hyperv(
        carrier: Carrier<crate::net::HyperVAddress>,
        socket: crate::op::BorrowedDescriptor<'_>,
    ) -> Result<Self, Carrier<crate::net::HyperVAddress>> {
        match crate::sys::os::socket_name(socket, crate::sys::NameSide::Peer) {
            Ok(crate::net::SocketName::HyperV(peer)) if &peer == carrier.peer() => {
                Self::new(carrier, LocalMode::Exclusive)
            }
            _ => Err(carrier),
        }
    }
}

impl<P> Local<P> {
    /// Bind an existing carrier, including any queued Initial.
    ///
    /// # Errors
    /// Returns the carrier unchanged if the atomic bound cannot fit a frame.
    #[expect(
        clippy::result_large_err,
        reason = "return the intact carrier without allocating on refusal"
    )]
    pub const fn new(carrier: Carrier<P>, mode: LocalMode) -> Result<Self, Carrier<P>> {
        if matches!(mode, LocalMode::Atomic(limit) if limit < PACKET_LIMIT + 2) {
            return Err(carrier);
        }
        Ok(Self {
            carrier,
            mode,
            incoming: [0; PACKET_LIMIT + 2],
            used: 0,
            ready: false,
            outgoing: None,
            offset: 0,
        })
    }

    /// The fixed route, including any incarnation.
    #[must_use]
    pub const fn peer(&self) -> &P {
        self.carrier.peer()
    }

    /// Start a TLS handshake. See [`Carrier::connect`].
    ///
    /// # Errors
    /// Returns the protocol's configuration or admission error.
    pub fn connect(
        &mut self,
        now: Instant,
        config: super::ClientConfig,
        transport: super::TransportConfig,
        name: &str,
    ) -> Result<ConnectionId<'static>, quinn_proto::ConnectError> {
        self.carrier.connect(now, config, transport, name)
    }

    /// Drive timers and return the unsent wire bytes. A pending write
    /// remains stable across polls. Retry held input after polling.
    ///
    /// # Errors
    /// Propagates [carrier polling errors](Carrier::poll).
    pub fn poll(&mut self, now: Instant) -> Result<Option<&[u8]>, Error> {
        self.deliver(now)?;
        let Some(packet) = self.carrier.poll(now)? else { return Ok(None) };
        if self.outgoing.is_none() {
            self.outgoing = Some(Frame::new(packet)?);
        }
        let Some(frame) = &self.outgoing else { return Ok(None) };
        let wire = frame.as_bytes();
        let start = if self.mode == LocalMode::Record { 2 } else { self.offset };
        wire.get(start..).map(Some).ok_or_else(invalid)
    }

    /// Commit the terminal byte count once. Zero retains the entire suffix.
    ///
    /// # Errors
    /// Missing output or excessive counts return `InvalidInput`. A positive
    /// short record or atomic write breaks the channel. Drop it on `BrokenPipe`.
    pub fn written(&mut self, count: usize) -> Result<(), Error> {
        let frame = self.outgoing.as_ref().ok_or_else(invalid)?;
        let start = if self.mode == LocalMode::Record { 2 } else { self.offset };
        let end = start.checked_add(count).ok_or_else(invalid)?;
        let len = frame.as_bytes().len();
        if end > len {
            return Err(invalid());
        }
        if end == len {
            self.carrier.advance();
            self.outgoing = None;
            self.offset = 0;
        } else if count != 0 {
            if self.mode != LocalMode::Exclusive {
                return Err(Error::new(ErrorKind::BrokenPipe));
            }
            self.offset = end;
        }
        Ok(())
    }

    /// Accept at most one packet. Return the number of input bytes copied.
    /// Resubmit any stream suffix. For records check truncation metadata
    /// or receive into at least 1201 bytes. Use `recv_unix` on Unix sockets.
    ///
    /// # Errors
    /// A different peer, empty chunk or wrong boundary returns `InvalidInput`.
    /// `Busy` consumes nothing. Poll output then retry. Discard truncated or
    /// oversized records, draining any remaining message chunks first.
    /// Close streams on invalid lengths.
    pub fn receive_from(
        &mut self,
        now: Instant,
        source: &P,
        bytes: &[u8],
        boundary: LocalRead,
    ) -> Result<usize, Error>
    where
        P: Eq,
    {
        if source != self.peer() {
            return Err(invalid());
        }
        self.deliver(now)?;
        if self.ready {
            return Err(Error::new(ErrorKind::Busy));
        }
        let count = match (self.mode, boundary) {
            (LocalMode::Record, LocalRead::Truncated) => {
                self.used = 0;
                return Err(invalid());
            }
            _ if bytes.is_empty() => return Err(invalid()),
            (LocalMode::Record, LocalRead::End | LocalRead::More) => {
                let Some(end) = record_end(self.used, bytes.len(), boundary) else {
                    self.used = 0;
                    return Err(invalid());
                };
                self.incoming.get_mut(self.used..end).ok_or_else(invalid)?.copy_from_slice(bytes);
                self.used = end;
                self.ready = boundary == LocalRead::End;
                bytes.len()
            }
            (LocalMode::Exclusive | LocalMode::Atomic(_), LocalRead::Bytes) => {
                self.stream(bytes)?
            }
            _ => return Err(invalid()),
        };
        self.deliver(now)?;
        Ok(count)
    }

    fn stream(&mut self, bytes: &[u8]) -> Result<usize, Error> {
        let target = self.incoming.get_mut(self.used..).ok_or_else(invalid)?;
        let count = bytes.len().min(target.len());
        target.split_at_mut(count).0.copy_from_slice(bytes.split_at(count).0);
        let end = self.used.checked_add(count).ok_or_else(invalid)?;
        let input = self.incoming.get(..end).ok_or_else(invalid)?;
        let extra = if let Some((_, rest)) = Frame::decode(input)? {
            self.ready = true;
            rest.len()
        } else {
            0
        };
        self.used = end.checked_sub(extra).ok_or_else(invalid)?;
        count.checked_sub(extra).ok_or_else(invalid)
    }

    fn deliver(&mut self, now: Instant) -> Result<(), Error> {
        if !self.ready {
            return Ok(());
        }
        let start = if self.mode == LocalMode::Record { 0 } else { 2 };
        let packet = self.incoming.get(start..self.used).ok_or_else(invalid)?;
        match self.carrier.receive(now, packet) {
            Err(error) if error.kind() == ErrorKind::Busy => return Ok(()),
            Err(error) => return Err(error),
            Ok(()) => {}
        }
        self.used = 0;
        self.ready = false;
        Ok(())
    }

    /// Check the receive boundary at EOF.
    ///
    /// # Errors
    /// `BrokenPipe` means a frame or message ended early. Poll a complete
    /// held packet before retrying `Busy`.
    pub const fn eof(&self) -> Result<(), Error> {
        if self.ready {
            return Err(Error::new(ErrorKind::Busy));
        }
        if self.used != 0 {
            return Err(Error::new(ErrorKind::BrokenPipe));
        }
        Ok(())
    }

    /// Next protocol wakeup.
    pub fn deadline(&mut self) -> Option<Instant> {
        self.carrier.deadline()
    }

    /// All live and drained connection IDs.
    pub fn connections(&self) -> impl Iterator<Item = ConnectionId<'static>> + '_ {
        self.carrier.connections()
    }

    /// Access application events, streams and QUIC datagrams.
    pub fn connection(&mut self, id: ConnectionId<'static>) -> Option<&mut Connection> {
        self.carrier.connection(id)
    }

    /// Release a drained connection's slot.
    pub fn take_drained(&mut self, id: ConnectionId<'static>) -> Option<Connection> {
        self.carrier.take_drained(id)
    }

    /// Close all connections and keep polling until drained.
    pub fn close_all(&mut self, now: Instant, code: super::VarInt, reason: &bytes::Bytes) {
        self.carrier.close_all(now, code, reason);
    }
}

// A continuation must leave room for at least one final byte.
fn record_end(used: usize, count: usize, boundary: LocalRead) -> Option<usize> {
    let end = used.checked_add(count)?;
    (end < PACKET_LIMIT || (end == PACKET_LIMIT && boundary == LocalRead::End)).then_some(end)
}

#[cfg(kani)]
#[path = "../../tests/kani/portable/quic/local.rs"]
mod proofs;

/// Read one local socket record or stream chunk without waiting.
///
/// Returns the byte count and the sender name if supplied. For unnamed
/// sockets use the connected peer's incarnation. For addressed datagrams
/// validate the name and incarnation before passing bytes to
/// [`Local::receive_from`]. A zero-byte stream read is EOF.
///
/// # Errors
/// macOS requires [`crate::quirks::Quirks::RECV_HANDLES_LATE_CLOEXEC`]
/// before reading (Q13). Concurrent process creation may inherit rights
/// and excess rights on control truncation can leak on that kernel.
/// An empty buffer, non-Unix socket, truncated data, descriptor rights or
/// invalid source is rejected. Discard the buffer on error. Close a stream
/// after a consumed invalid chunk. All visible rights are closed.
/// Other socket errors, including `WouldBlock`, preserve the OS code.
#[cfg(unix)]
pub fn recv_unix(
    socket: std::os::fd::BorrowedFd<'_>,
    buffer: &mut [u8],
    quirks: crate::quirks::Quirks,
) -> Result<(usize, Option<crate::net::UnixAddress>), Error> {
    use crate::net::UnixAddress;
    use crate::quirks::Quirks;
    use rustix::net::{AddressFamily, RecvAncillaryBuffer, RecvFlags, ReturnFlags, SocketAddrUnix};
    use std::os::unix::ffi::OsStrExt as _;

    if cfg!(target_os = "macos") && !quirks.contains(Quirks::RECV_HANDLES_LATE_CLOEXEC) {
        return Err(Error::new(ErrorKind::Unsupported));
    }
    if buffer.is_empty()
        || rustix::net::getsockname(socket)?.address_family() != AddressFamily::UNIX
    {
        return Err(invalid());
    }
    let flags = core::cfg_select! {
        target_os = "macos" => RecvFlags::DONTWAIT,
        _ => RecvFlags::DONTWAIT | RecvFlags::CMSG_CLOEXEC,
    };
    let mut space =
        [core::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(crate::op::MAX_HANDLES))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let result =
        rustix::net::recvmsg(socket, &mut [std::io::IoSliceMut::new(buffer)], &mut control, flags)?;
    // Draining drops each OwnedFd, even when the data was truncated.
    let unexpected = control.drain().count() != 0;
    if unexpected || result.flags.intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC) {
        return Err(invalid());
    }
    let Some(address) = result.address else { return Ok((result.bytes, None)) };
    let unix = SocketAddrUnix::try_from(address)?;
    #[cfg(target_os = "linux")]
    if let Some(name) = unix.abstract_name() {
        return Ok((result.bytes, Some(UnixAddress::abstract_name(name)?)));
    }
    let source = unix
        .path_bytes()
        .filter(|name| !name.is_empty())
        .map(|bytes| UnixAddress::path(std::path::Path::new(std::ffi::OsStr::from_bytes(bytes))))
        .transpose()?;
    Ok((result.bytes, source))
}
