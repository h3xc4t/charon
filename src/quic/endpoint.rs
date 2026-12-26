use alloc::sync::Arc;
use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};
use core::num::{NonZeroU16, NonZeroUsize};
use std::time::Instant;

use bytes::BytesMut;
use quinn_proto::{ConnectionHandle, DatagramEvent, EndpointConfig, Incoming, Transmit};

use crate::buf::{Heap, IoBuf};
use crate::engine::Engine;
use crate::error::{Error, ErrorKind};
use crate::net::{
    Datagrams, NetOp, ReceiveControl, ReceivedControl, ReceivedMessage, SendPacketInfo,
    SendSegmentation,
};
use crate::op::{Completion, Done, SyscallOp, TerminalOutcome, Ticket};
use crate::resource::{Datagram, Registered, ResourceId};
use crate::state::{Canceling, Running, Unsubmitted};

use super::crypto::{HmacKey, tls_provider};
use super::{ClientConfig, Connection, ServerConfig};

const UDP_CAPACITY: usize = 65_535;
const RECEIVE_BUDGET: usize = 16;
const SEND_BATCH: usize = crate::op::MAX_IOV;

/// How a server treats an Initial with an unvalidated source address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressValidation {
    /// Let the handshake validate addresses within QUIC's amplification limit.
    Handshake,
    /// Send a Retry before accepting an unvalidated address.
    Retry,
}

/// How QUIC submits outgoing UDP datagrams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendMode {
    /// Ask the protocol library for one UDP datagram per transmit.
    Single,
    /// Request kernel segmentation for batches. A side-effect-free
    /// unsupported admission sends the queued datagrams individually
    /// and disables batching for subsequent transmits.
    PreferOffload,
}

/// Identifies a connection within its endpoint. The endpoint never reuses IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnectionId<'e> {
    origin: Origin<'e>,
    sequence: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Origin<'e> {
    Udp(ResourceId<'e>),
    Carrier(SocketAddr),
}

struct Entry<'e> {
    id: ConnectionId<'e>,
    handle: ConnectionHandle,
    connection: Connection,
}

enum Flight<'e> {
    Running(Ticket<'e, Running>),
    Canceling(Ticket<'e, Canceling>),
}

impl<'e> Flight<'e> {
    fn matches(&self, completion: &Completion<Heap>) -> bool {
        let cookie = match self {
            Self::Running(ticket) => ticket.cookie(),
            Self::Canceling(ticket) => ticket.cookie(),
        };
        cookie == completion.cookie
    }

    fn cancel(slot: &mut Option<Self>, engine: &mut Engine<'e, Heap>) {
        if let Some(Self::Running(ticket)) = slot.take_if(|entry| matches!(entry, Self::Running(_)))
        {
            *slot = Some(Self::Canceling(engine.cancel(ticket)));
        }
    }
}

struct ReceiveBatch {
    buf: IoBuf<Heap, Unsubmitted>,
    ranges: Datagrams,
    peer: SocketAddr,
    local_ip: Option<IpAddr>,
}

struct PendingSend {
    transmit: Transmit,
    consumed: usize,
}

/// Drives one QUIC endpoint over a registered UDP socket.
///
/// The socket must be bound and unconnected. Its socket-default UDP send
/// segmentation must be disabled. Set packet-info options before registration
/// when source-address selection is needed. The endpoint keeps one send, one
/// receive and one timer in flight at most. The engine retains all buffers
/// handed to it until terminal completion. Forward every completion through
/// [`Self::complete`] and call [`Self::drive`] after application work or a
/// completion. Use a single clock and a single engine for an endpoint.
pub struct Endpoint<'e> {
    socket: Option<Registered<'e, Datagram>>,
    origin: Origin<'e>,
    protocol: quinn_proto::Endpoint,
    connections: Vec<Entry<'e>>,
    limit: usize,
    next_id: u64,
    address_validation: AddressValidation,
    send_mode: SendMode,
    cursor: usize,
    rx: Option<IoBuf<Heap, Unsubmitted>>,
    tx: Option<IoBuf<Heap, Unsubmitted>>,
    rx_ticket: Option<Flight<'e>>,
    tx_ticket: Option<Flight<'e>>,
    timer: Option<Flight<'e>>,
    deadline: Option<Instant>,
    batch: Option<ReceiveBatch>,
    transmit: Option<PendingSend>,
    scratch: Vec<u8>,
    discarded_receives: u64,
    closing: bool,
    stopped: bool,
}

impl core::fmt::Debug for Endpoint<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Endpoint")
            .field("socket", &self.socket)
            .field("connections", &self.connections.len())
            .field("stopped", &self.stopped)
            .finish_non_exhaustive()
    }
}

impl<'e> Endpoint<'e> {
    /// Create an endpoint with a fixed maximum number of live connections.
    ///
    /// # Errors
    /// Returns an error if the OS cannot create the endpoint's reset key
    /// or the connection table cannot reserve the requested capacity.
    pub fn new(
        socket: Registered<'e, Datagram>,
        server: Option<ServerConfig>,
        limit: NonZeroUsize,
        address_validation: AddressValidation,
        send_mode: SendMode,
    ) -> Result<Self, Error> {
        Self::build(
            Some(socket),
            Origin::Udp(socket.id()),
            server,
            limit,
            address_validation,
            send_mode,
        )
    }

    fn build(
        socket: Option<Registered<'e, Datagram>>,
        origin: Origin<'e>,
        server: Option<ServerConfig>,
        limit: NonZeroUsize,
        address_validation: AddressValidation,
        send_mode: SendMode,
    ) -> Result<Self, Error> {
        let connections = crate::fallible::vec(limit.get())?;
        let scratch =
            crate::fallible::vec(if socket.is_some() { UDP_CAPACITY } else { PACKET_LIMIT })?;
        let provider = tls_provider();
        let mut secret = zeroize::Zeroizing::new([0; 32]);
        provider
            .secure_random
            .fill(&mut *secret)
            .map_err(|_| Error::new(ErrorKind::Unsupported))?;
        let key = HmacKey::new(&provider, &secret)?;
        let mut configuration = EndpointConfig::new(Arc::new(key));
        configuration.supported_versions(crate::fallible::to_vec(&[1])?);
        let (rx, tx) = if socket.is_some() {
            (Some(IoBuf::try_heap(UDP_CAPACITY)?), Some(IoBuf::try_heap(UDP_CAPACITY)?))
        } else {
            configuration
                .max_udp_payload_size(1200)
                .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
            (None, None)
        };
        let protocol =
            quinn_proto::Endpoint::new(Arc::new(configuration), server.map(Arc::new), false, None);
        Ok(Self {
            socket,
            origin,
            protocol,
            connections,
            limit: limit.get(),
            next_id: 0,
            address_validation,
            send_mode,
            cursor: 0,
            rx,
            tx,
            rx_ticket: None,
            tx_ticket: None,
            timer: None,
            deadline: None,
            batch: None,
            transmit: None,
            scratch,
            discarded_receives: 0,
            closing: false,
            stopped: false,
        })
    }

    /// Start a client handshake. `name` is the certificate identity.
    ///
    /// # Errors
    /// Returns a connection configuration error or `EndpointStopping`
    /// if the endpoint is closing or is at its connection limit.
    pub fn connect(
        &mut self,
        now: Instant,
        configuration: ClientConfig,
        peer: SocketAddr,
        name: &str,
    ) -> Result<ConnectionId<'e>, quinn_proto::ConnectError> {
        let Some(id) = self.reserve_connection() else {
            return Err(quinn_proto::ConnectError::EndpointStopping);
        };
        let (handle, connection) = self.protocol.connect(now, configuration, peer, name)?;
        self.connections.push(Entry { id, handle, connection });
        Ok(id)
    }

    /// Connections owned by the endpoint, including drained connections
    /// whose terminal events are still available to the application.
    pub fn connections(&self) -> impl Iterator<Item = ConnectionId<'e>> + '_ {
        self.connections.iter().map(|entry| entry.id)
    }

    /// Access application streams, datagrams and connection events.
    /// The endpoint drives packets, endpoint events and timers.
    pub fn connection(&mut self, id: ConnectionId<'e>) -> Option<&mut Connection> {
        self.connections.iter_mut().find(|entry| entry.id == id).map(|entry| &mut entry.connection)
    }

    /// Return a drained connection and release its admission slot. Its
    /// remaining application events and statistics travel with it.
    pub fn take_drained(&mut self, id: ConnectionId<'e>) -> Option<Connection> {
        let index = self
            .connections
            .iter()
            .position(|entry| entry.id == id && entry.connection.is_drained())?;
        Some(self.connections.swap_remove(index).connection)
    }

    /// Number of receive completions dropped for missing peer or boundaries
    /// or for payload truncation.
    #[must_use]
    pub const fn discarded_receives(&self) -> u64 {
        self.discarded_receives
    }

    /// Start graceful connection close. Continue driving to send close
    /// frames and drain the connections.
    pub fn close_all(&mut self, now: Instant, code: super::VarInt, reason: &bytes::Bytes) {
        self.closing = true;
        for entry in &mut self.connections {
            entry.connection.close(now, code, reason.clone());
        }
    }

    /// Stop submitting work and request cancellation of all live I/O.
    /// Continue forwarding completions until [`Self::is_quiescent`].
    pub fn cancel_io(&mut self, engine: &mut Engine<'e, Heap>) {
        self.stopped = true;
        Flight::cancel(&mut self.rx_ticket, engine);
        Flight::cancel(&mut self.tx_ticket, engine);
        Flight::cancel(&mut self.timer, engine);
    }

    /// All of this endpoint's engine work has returned after cancellation.
    #[must_use]
    pub const fn is_quiescent(&self) -> bool {
        self.stopped && self.rx_ticket.is_none() && self.tx_ticket.is_none() && self.timer.is_none()
    }

    /// Advance the protocol and submit available I/O. A true result means
    /// application events may be ready or buffered input needs another
    /// call before blocking in the engine.
    ///
    /// # Errors
    /// Returns an admission error. On `Busy`, drive again after reaping
    /// engine work. Queued datagrams and accepted operations remain live.
    pub fn drive(&mut self, engine: &mut Engine<'e, Heap>, now: Instant) -> Result<bool, Error> {
        if self.stopped {
            return Ok(false);
        }
        let changed = self.service_connections(now) | self.receive_packets(now);
        if self.transmit.is_none() && self.tx.is_some() {
            self.poll_transmit(now);
        }
        self.submit_send(engine)?;
        self.submit_receive(engine)?;
        let deadline =
            self.connections.iter_mut().filter_map(|entry| entry.connection.poll_timeout()).min();
        self.arm_timer(engine, now, deadline)?;
        Ok(changed || (self.batch.is_some() && self.transmit.is_none()))
    }

    /// Consume an endpoint completion and return unrelated completions intact.
    ///
    /// # Errors
    /// Returns the engine's terminal error for an endpoint operation. Its
    /// buffer still returns to the endpoint. A failed send is packet loss
    /// from QUIC's perspective and is never resubmitted by this adapter.
    pub fn complete(
        &mut self,
        completion: Completion<Heap>,
    ) -> Result<Option<Completion<Heap>>, Error> {
        let outcome = completion.outcome;
        if self.rx_ticket.as_ref().is_some_and(|ticket| ticket.matches(&completion)) {
            let Done::RecvMsg { mut bufs, message } = completion.done else {
                return Err(Error::new(ErrorKind::InvalidInput));
            };
            let received = bufs.pop().ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
            let buf = received.reset();
            self.rx_ticket = None;
            self.receive_complete(
                buf,
                message.filter(|_| matches!(outcome, TerminalOutcome::Completed(_))),
            );
        } else if self.tx_ticket.as_ref().is_some_and(|ticket| ticket.matches(&completion)) {
            let Done::SendMsg(mut bufs) = completion.done else {
                return Err(Error::new(ErrorKind::InvalidInput));
            };
            let sent = bufs.pop().ok_or_else(|| Error::new(ErrorKind::InvalidInput))?;
            self.tx_ticket = None;
            let mut buf = sent.reset();
            buf.clear();
            self.tx = Some(buf);
        } else if self.timer.as_ref().is_some_and(|ticket| ticket.matches(&completion)) {
            let canceling = matches!(self.timer.take(), Some(Flight::Canceling(_)));
            self.deadline = None;
            if canceling {
                return Ok(None);
            }
        } else {
            return Ok(Some(completion));
        }
        if !self.stopped {
            let _bytes = outcome.to_result()?;
        }
        Ok(None)
    }

    fn reserve_connection(&mut self) -> Option<ConnectionId<'e>> {
        if self.closing || self.stopped || self.connections.len() >= self.limit {
            return None;
        }
        let id = ConnectionId { origin: self.origin, sequence: self.next_id };
        self.next_id = self.next_id.checked_add(1)?;
        Some(id)
    }

    fn receive_complete(
        &mut self,
        buf: IoBuf<Heap, Unsubmitted>,
        message: Option<ReceivedMessage>,
    ) {
        let Some(message) = message.filter(|_| !self.stopped) else {
            self.rx = Some(buf);
            return;
        };
        let ranges = u32::try_from(buf.len()).ok().and_then(|bytes| message.datagrams(bytes));
        if !message.payload_truncated
            && let (Some(peer), Some(ranges)) = (message.source, ranges)
        {
            let local_ip = match message.control {
                ReceivedControl::Complete(info) | ReceivedControl::Truncated(info) => {
                    info.map(|info| info.destination)
                }
                ReceivedControl::NotRequested | ReceivedControl::Malformed => None,
            };
            self.batch = Some(ReceiveBatch { buf, ranges, peer, local_ip });
            return;
        }
        // The counter remains readable after any number of discards.
        self.discarded_receives = self.discarded_receives.saturating_add(1);
        self.rx = Some(buf);
    }

    fn receive_packets(&mut self, now: Instant) -> bool {
        let mut processed = false;
        for _ in 0..RECEIVE_BUDGET {
            if self.transmit.is_some() {
                break;
            }
            let Some(batch) = self.batch.as_mut() else { break };
            let Some(range) = batch.ranges.next() else {
                self.rx = self.batch.take().map(|batch| batch.buf);
                break;
            };
            let (Ok(start), Ok(end)) = (usize::try_from(range.start), usize::try_from(range.end))
            else {
                continue;
            };
            let Some(payload) = batch.buf.as_slice().get(start..end) else { continue };
            let datagram = BytesMut::from(payload);
            let (peer, local_ip) = (batch.peer, batch.local_ip);
            self.handle_packet(now, peer, local_ip, datagram);
            processed = true;
        }
        processed
    }

    fn handle_packet(
        &mut self,
        now: Instant,
        peer: SocketAddr,
        local_ip: Option<IpAddr>,
        datagram: BytesMut,
    ) {
        self.scratch.clear();
        match self.protocol.handle(now, peer, local_ip, None, datagram, &mut self.scratch) {
            Some(DatagramEvent::ConnectionEvent(handle, event)) => {
                self.connection_event(handle, event);
            }
            Some(DatagramEvent::NewConnection(incoming)) => self.incoming(now, incoming),
            Some(DatagramEvent::Response(transmit)) => self.queue_transmit(transmit),
            None => {}
        }
    }

    fn connection_event(&mut self, handle: ConnectionHandle, event: quinn_proto::ConnectionEvent) {
        if let Some(entry) = self
            .connections
            .iter_mut()
            .find(|entry| entry.handle == handle && !entry.connection.is_drained())
        {
            entry.connection.handle_event(event);
        }
    }

    fn incoming(&mut self, now: Instant, incoming: Incoming) {
        let Some(id) = self.reserve_connection() else {
            let transmit = self.protocol.refuse(incoming, &mut self.scratch);
            self.queue_transmit(transmit);
            return;
        };
        if self.address_validation == AddressValidation::Retry
            && !incoming.remote_address_validated()
            && incoming.may_retry()
        {
            let transmit = match self.protocol.retry(incoming, &mut self.scratch) {
                Ok(transmit) => transmit,
                Err(error) => self.protocol.refuse(error.into_incoming(), &mut self.scratch),
            };
            self.queue_transmit(transmit);
            return;
        }
        match self.protocol.accept(incoming, now, &mut self.scratch, None) {
            Ok((handle, connection)) => self.connections.push(Entry { id, handle, connection }),
            Err(error) => {
                if let Some(transmit) = error.response {
                    self.queue_transmit(transmit);
                }
            }
        }
    }

    fn service_connections(&mut self, now: Instant) -> bool {
        let mut expired = false;
        for entry in &mut self.connections {
            if entry.connection.poll_timeout().is_some_and(|deadline| deadline <= now) {
                entry.connection.handle_timeout(now);
                expired = true;
            }
            Self::relay_endpoint_events(&mut self.protocol, entry);
        }
        expired
    }

    fn relay_endpoint_events(protocol: &mut quinn_proto::Endpoint, entry: &mut Entry<'e>) {
        while let Some(event) = entry.connection.poll_endpoint_events() {
            if let Some(reply) = protocol.handle_event(entry.handle, event) {
                entry.connection.handle_event(reply);
            }
        }
    }

    fn poll_transmit(&mut self, now: Instant) {
        self.scratch.clear();
        let batch = match self.send_mode {
            SendMode::Single => 1,
            SendMode::PreferOffload => SEND_BATCH,
        };
        let len = self.connections.len();
        for _ in 0..len {
            if self.cursor >= len {
                self.cursor = 0;
            }
            let Some(entry) = self.connections.get_mut(self.cursor) else { break };
            self.cursor = self.cursor.wrapping_add(1);
            if let Some(transmit) = entry.connection.poll_transmit(now, batch, &mut self.scratch) {
                self.queue_transmit(transmit);
                break;
            }
        }
    }

    const fn queue_transmit(&mut self, transmit: Transmit) {
        self.transmit = Some(PendingSend { transmit, consumed: 0 });
    }

    fn submit_send(&mut self, engine: &mut Engine<'e, Heap>) -> Result<(), Error> {
        let Some(pending) = self.transmit.as_mut() else { return Ok(()) };
        let Some(mut buf) = self.tx.take() else {
            return Ok(());
        };
        let (end, segmentation) = pending.send_range(self.send_mode);
        let Some(bytes) = self.scratch.get(pending.consumed..end) else {
            self.tx = Some(buf);
            self.transmit = None;
            return Err(Error::new(ErrorKind::InvalidInput));
        };
        if bytes.len() > buf.capacity() {
            self.tx = Some(buf);
            self.transmit = None;
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        let _bytes = buf.fill_from(bytes);
        let op = NetOp::SendDatagram {
            socket: self.socket.ok_or_else(|| Error::new(ErrorKind::InvalidInput))?,
            bufs: crate::buf::IoBufs::from(buf),
            peer: Some(pending.transmit.destination),
            packet_info: pending
                .transmit
                .src_ip
                .map(|source| SendPacketInfo { source, interface: None }),
            segmentation,
            transmit_time: None,
        };
        match engine.submit(op.lower()) {
            Ok(ticket) => {
                self.tx_ticket = Some(Flight::Running(ticket));
                pending.consumed = end;
                if end == pending.transmit.size {
                    self.transmit = None;
                }
                Ok(())
            }
            Err(rejected) => {
                let SyscallOp::SendMsg { mut bufs, .. } = rejected.op else {
                    return Err(Error::new(ErrorKind::InvalidInput));
                };
                self.tx = bufs.pop();
                if matches!(segmentation, SendSegmentation::Offload(_))
                    && rejected.error.kind() == ErrorKind::Unsupported
                {
                    self.send_mode = SendMode::Single;
                    return self.submit_send(engine);
                }
                Err(rejected.error)
            }
        }
    }

    fn submit_receive(&mut self, engine: &mut Engine<'e, Heap>) -> Result<(), Error> {
        let Some(mut buf) = self.rx.take() else { return Ok(()) };
        buf.set_len(0);
        let op = NetOp::ReceiveDatagram {
            socket: self.socket.ok_or_else(|| Error::new(ErrorKind::InvalidInput))?,
            bufs: crate::buf::IoBufs::from(buf),
            control: ReceiveControl::PacketInfo,
        };
        match engine.submit(op.lower()) {
            Ok(ticket) => {
                self.rx_ticket = Some(Flight::Running(ticket));
                Ok(())
            }
            Err(rejected) => {
                let SyscallOp::RecvMsg { mut bufs, .. } = rejected.op else {
                    return Err(Error::new(ErrorKind::InvalidInput));
                };
                self.rx = bufs.pop();
                Err(rejected.error)
            }
        }
    }

    fn arm_timer(
        &mut self,
        engine: &mut Engine<'e, Heap>,
        now: Instant,
        deadline: Option<Instant>,
    ) -> Result<(), Error> {
        if self.timer.is_some() {
            if deadline.is_none() || deadline < self.deadline {
                Flight::cancel(&mut self.timer, engine);
            }
            return Ok(());
        }
        if let Some(deadline) = deadline {
            let ticket = engine
                .submit(SyscallOp::Timeout { duration: deadline.saturating_duration_since(now) })
                .map_err(|rejected| rejected.error)?;
            self.timer = Some(Flight::Running(ticket));
            self.deadline = Some(deadline);
        }
        Ok(())
    }
}

impl PendingSend {
    fn send_range(&self, mode: SendMode) -> (usize, SendSegmentation) {
        let size = self.transmit.size;
        let Some(segment) = self.transmit.segment_size else {
            return (size, SendSegmentation::Socket);
        };
        if mode == SendMode::PreferOffload
            && self.consumed == 0
            && let Some(segment) = NonZeroU16::new(u16::try_from(segment).unwrap_or_default())
        {
            return (size, SendSegmentation::Offload(segment));
        }
        let end = self.consumed.saturating_add(segment).min(size);
        (end, SendSegmentation::Socket)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/portable/quic/endpoint.rs"]
mod tests;

/// Maximum QUIC packet size on a fixed peer carrier, excluding framing.
pub const PACKET_LIMIT: usize = 1200;

/// One bidirectional path to a fixed peer, with application-owned I/O.
///
/// Bind a fresh endpoint to each peer incarnation. The caller demultiplexes
/// before calling [`Self::receive`] and sends only to [`Self::peer`].
/// Never rebind a live path. Use [`Self::deadline`] to wake on packet loss.
/// The protocol's remote address is an opaque random token, never a route.
#[derive(Debug)]
pub struct Carrier<P> {
    inner: Endpoint<'static>,
    peer: P,
    token: SocketAddr,
}

impl<P> Carrier<P> {
    /// Bind one stable peer. Pass `None` for client-only operation.
    /// Disables migration, preferred addresses and MTU discovery.
    ///
    /// # Errors
    /// Returns allocation or entropy failures, or `InvalidInput` if the server transport settings are shared.
    pub fn new(
        peer: P,
        mut server: Option<ServerConfig>,
        limit: NonZeroUsize,
        validation: AddressValidation,
    ) -> Result<Self, Error> {
        let mut bytes = [0; 16];
        let provider = tls_provider();
        provider.secure_random.fill(&mut bytes).map_err(|_| Error::new(ErrorKind::Unsupported))?;
        bytes[0] = 0xfd;
        let token = SocketAddr::new(IpAddr::V6(bytes.into()), 1);
        if let Some(config) = &mut server {
            // Cloned server configurations must never share address-token authority.
            let mut secret = zeroize::Zeroizing::new([0; 32]);
            provider
                .secure_random
                .fill(&mut *secret)
                .map_err(|_| Error::new(ErrorKind::Unsupported))?;
            let key = super::crypto::TokenKey::new(&provider, &secret)?;
            config
                .token_key(Arc::new(key))
                .migration(false)
                .preferred_address_v4(None)
                .preferred_address_v6(None);
            fix_mtu(
                Arc::get_mut(&mut config.transport)
                    .ok_or_else(|| Error::new(ErrorKind::InvalidInput))?,
            );
        }
        let inner = Endpoint::build(
            None,
            Origin::Carrier(token),
            server,
            limit,
            validation,
            SendMode::Single,
        )?;
        Ok(Self { inner, peer, token })
    }

    /// The caller's actual route, including any peer incarnation.
    pub const fn peer(&self) -> &P {
        &self.peer
    }

    /// Start a TLS handshake using the supplied transport settings.
    /// The path overrides MTU and segmentation settings.
    ///
    /// # Errors
    /// Returns the protocol's configuration or admission error.
    pub fn connect(
        &mut self,
        now: Instant,
        mut config: ClientConfig,
        mut transport: super::TransportConfig,
        name: &str,
    ) -> Result<ConnectionId<'static>, quinn_proto::ConnectError> {
        fix_mtu(&mut transport);
        config.transport_config(Arc::new(transport));
        self.inner.connect(now, config, self.token, name)
    }

    /// Receive a record from an addressed channel. The peer key must
    /// include its incarnation if addresses can be reused. Drop truncated
    /// records before calling this method.
    ///
    /// # Errors
    /// Rejects a different source before handing any bytes to QUIC.
    /// Otherwise has the same errors as [`Self::receive`].
    pub fn receive_from(&mut self, now: Instant, source: &P, packet: &[u8]) -> Result<(), Error>
    where
        P: Eq,
    {
        if source != &self.peer {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        self.receive(now, packet)
    }

    /// Accept exactly one complete packet from the bound peer.
    /// Receive into at least 1201 bytes or check truncation metadata first.
    ///
    /// # Errors
    /// Rejects empty or oversized packets. On Busy, keep the packet,
    /// drain output, then retry. Neither error consumes the input.
    pub fn receive(&mut self, now: Instant, packet: &[u8]) -> Result<(), Error> {
        if packet.is_empty() || packet.len() > PACKET_LIMIT {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        if self.inner.transmit.is_some() {
            return Err(Error::new(ErrorKind::Busy));
        }
        self.inner.handle_packet(now, self.token, None, BytesMut::from(packet));
        Ok(())
    }

    /// Drive timers and retrieve one packet. Repeat until empty.
    /// Backpressure preserves the packet until [`Self::advance`].
    ///
    /// # Errors
    /// Refuses a protocol transmit outside the bound path or packet limit.
    pub fn poll(&mut self, now: Instant) -> Result<Option<&[u8]>, Error> {
        self.inner.service_connections(now);
        if self.inner.transmit.is_none() {
            self.inner.poll_transmit(now);
        }
        let Some(pending) = &self.inner.transmit else { return Ok(None) };
        let tx = &pending.transmit;
        if tx.destination != self.token
            || tx.segment_size.is_some()
            || !(1..=PACKET_LIMIT).contains(&tx.size)
        {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        self.inner
            .scratch
            .get(..tx.size)
            .map(Some)
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput))
    }

    /// Release the queued packet after sending, copying or deliberate loss.
    pub const fn advance(&mut self) {
        self.inner.transmit = None;
    }

    /// Next timer wakeup. Poll again after any input or application action.
    pub fn deadline(&mut self) -> Option<Instant> {
        self.inner.connections.iter_mut().filter_map(|entry| entry.connection.poll_timeout()).min()
    }

    /// All live and drained connection IDs.
    pub fn connections(&self) -> impl Iterator<Item = ConnectionId<'static>> + '_ {
        self.inner.connections()
    }

    /// Access application events, streams and QUIC datagrams.
    pub fn connection(&mut self, id: ConnectionId<'static>) -> Option<&mut Connection> {
        self.inner.connection(id)
    }

    /// Release a drained connection's slot.
    pub fn take_drained(&mut self, id: ConnectionId<'static>) -> Option<Connection> {
        self.inner.take_drained(id)
    }

    /// Stop new admission and close all connections. Keep polling to drain.
    pub fn close_all(&mut self, now: Instant, code: super::VarInt, reason: &bytes::Bytes) {
        self.inner.close_all(now, code, reason);
    }
}

fn fix_mtu(config: &mut super::TransportConfig) {
    config
        .min_mtu(1200)
        .initial_mtu(1200)
        .mtu_discovery_config(None)
        .enable_segmentation_offload(false);
}
