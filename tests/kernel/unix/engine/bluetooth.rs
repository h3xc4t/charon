//! Bluetooth sockets: naming and refusal without a peer, and RFCOMM and
//! L2CAP over a real link.

use super::*;
use crate::net::BluetoothProtocol;

fn bluetooth_socket(
    engine: &mut Engine<'_, Heap>,
    protocol: BluetoothProtocol,
) -> Completion<Heap> {
    let kind = match protocol {
        BluetoothProtocol::Rfcomm => SocketType::Stream,
        BluetoothProtocol::L2cap => SocketType::SeqPacket,
    };
    let _ticket = engine
        .submit(SyscallOp::Socket { domain: SocketDomain::Bluetooth(protocol), kind, setup: None })
        .expect("submit");
    only(engine)
}

/// A socket exists only where the system has Bluetooth. Without a peer it
/// names none and carries nothing.
#[test]
fn a_bluetooth_socket_without_a_peer_is_refused() {
    each(&with_inline(), |engine| {
        for protocol in [BluetoothProtocol::Rfcomm, BluetoothProtocol::L2cap] {
            let done = bluetooth_socket(engine, protocol);
            if let TerminalOutcome::Failed { effect, .. } = done.outcome {
                assert_eq!(effect, FailureEffect::NoEffect);
                continue;
            }
            let socket = created(done);
            assert_socket_flags(&socket);
            let name = engine.local_address(socket.as_fd()).expect("local");
            core::assert_matches!(
                name,
                crate::net::SocketName::Bluetooth(name) if name.protocol() == protocol
            );
            let error = engine.peer_address(socket.as_fd()).expect_err("no peer");
            assert_eq!(error.kind(), ErrorKind::NotConnected);
            #[cfg(feature = "quic")]
            link::refuses(
                &socket,
                protocol,
                crate::net::BluetoothDeviceAddress::new([2, 0, 0, 0, 0, 1]),
            );
        }
    });
}

/// The kernel module `ng_btsocket` has the sockets. An RFCOMM socket would take the options and
/// ignore them.
#[cfg(target_os = "freebsd")]
#[test]
fn l2cap_options_reach_the_kernel() {
    use crate::options::SocketOption;
    use crate::options::freebsd::{FreeBsdOption, L2capOption as O};
    use std::os::fd::AsRawFd as _;

    fn set(id: ResourceId<'_>, option: O) -> SyscallOp<'_, '_, Heap> {
        let option = SocketOption::FreeBsd(FreeBsdOption::L2cap(option));
        SyscallOp::SetOption { target: id.into(), option }
    }
    each(&with_inline(), |engine| {
        let tcp = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let tcp = engine.register(OwnedFd::from(tcp)).expect("register").id();
        let rejected = engine.submit(set(tcp, O::ReceiveMtu(700))).expect_err("TCP");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);

        let rfcomm = bluetooth_socket(engine, BluetoothProtocol::Rfcomm);
        if matches!(rfcomm.outcome, TerminalOutcome::Failed { .. }) {
            return;
        }
        let rfcomm = engine.register(created(rfcomm)).expect("register").id();
        let rejected = engine.submit(set(rfcomm, O::ReceiveMtu(700))).expect_err("RFCOMM");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);

        let l2cap = bluetooth_socket(engine, BluetoothProtocol::L2cap);
        let l2cap = created(l2cap);
        let copy = l2cap.try_clone().expect("duplicate");
        let l2cap = engine.register(l2cap).expect("register").id();
        for (option, name, stored) in [
            (O::ReceiveMtu(700), 1, 700),
            (O::FlushTimeout(20), 5, 20),
            (O::Encrypted(true), 6, 1),
            (O::Encrypted(false), 6, 0),
        ] {
            let _ticket = engine.submit(set(l2cap, option)).expect("admitted");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0), "{option:?}");
            let mut value = [0_u8; 2];
            let mut size: libc::socklen_t = 2;
            // SAFETY: the kernel writes at most `size` bytes, which `value` holds.
            let read = unsafe {
                let value = value.as_mut_ptr().cast();
                libc::getsockopt(copy.as_raw_fd(), 0x1609, name, value, &raw mut size)
            };
            assert_eq!(read, 0, "{}", std::io::Error::last_os_error());
            // The kernel keeps the encryption switch in one byte.
            let found = if size == 1 { u16::from(value[0]) } else { u16::from_ne_bytes(value) };
            assert_eq!(found, stored, "{option:?}");
        }
    });
}

/// Linux also has L2CAP streams, whose address must not be read as RFCOMM's.
#[cfg(target_os = "linux")]
#[test]
fn an_l2cap_stream_is_not_named_as_rfcomm() {
    let socket = rustix::net::socket(
        rustix::net::AddressFamily::BLUETOOTH,
        rustix::net::SocketType::STREAM,
        None,
    );
    let Ok(socket) = socket else { return };
    each(&[BackendMask::INLINE], |engine| {
        let error = engine.local_address(socket.as_fd()).expect_err("not RFCOMM");
        assert_eq!(error.kind(), ErrorKind::Unsupported);
    });
}

#[cfg(feature = "quic")]
mod link {
    //! One half of a link per process. Set `CHARON_BT_ROLE` to `server` or
    //! `client`, and `CHARON_BT_ADAPTER` and `CHARON_BT_PEER` to the two
    //! adapters' addresses, such as `02:00:00:00:00:01`.

    use super::super::shared_tests::quic::carrier_configs;
    use super::*;
    use crate::net::{BluetoothAddress, BluetoothDeviceAddress, SocketName};
    use crate::quic::{
        AddressValidation, Carrier, Connection, ConnectionId, Local, LocalRead, Records,
        TransportConfig, VarInt,
    };
    use core::num::NonZeroUsize;
    use std::time::Instant;

    const CHANNEL: u8 = 22;
    const PSM: u16 = 0x1001;
    const TTL: Duration = Duration::from_secs(5);
    /// The client's incoming L2CAP MTU. The server keeps the default 672.
    #[cfg(target_os = "linux")]
    const CLIENT_MTU: u16 = 300;

    struct Role {
        server: bool,
        adapter: BluetoothDeviceAddress,
        peer: BluetoothDeviceAddress,
    }

    impl Role {
        fn from_env() -> Self {
            let device = |name| {
                let text = std::env::var(name).expect(name);
                let mut octets = [0; 6];
                let mut parts = text.split(':');
                for octet in &mut octets {
                    let part = parts.next().expect("six octets");
                    *octet = u8::from_str_radix(part, 16).expect("hexadecimal octet");
                }
                assert!(parts.next().is_none(), "six octets");
                BluetoothDeviceAddress::new(octets)
            };
            let role = std::env::var("CHARON_BT_ROLE").expect("CHARON_BT_ROLE");
            assert!(["server", "client"].contains(&role.as_str()), "a known role");
            Self {
                server: role == "server",
                adapter: device("CHARON_BT_ADAPTER"),
                peer: device("CHARON_BT_PEER"),
            }
        }

        /// A connected socket and the name its peer has.
        #[expect(clippy::panic, reason = "test helper: another address family fails the test")]
        fn connect(
            &self,
            engine: &mut Engine<'_, Heap>,
            protocol: BluetoothProtocol,
        ) -> (OwnedFd, BluetoothAddress) {
            let socket = if self.server {
                let listener = created(bluetooth_socket(engine, protocol));
                let address = endpoint(protocol, self.adapter);
                let _ticket = engine
                    .submit(SyscallOp::Bind {
                        target: listener.as_fd().into(),
                        address: address.into(),
                    })
                    .expect("bind");
                assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
                assert_eq!(listen(engine, &listener), TerminalOutcome::Completed(0));
                let _ticket = engine
                    .submit(SyscallOp::Accept { target: listener.as_fd().into(), setup: None })
                    .expect("accept");
                created(only(engine))
            } else {
                self.dial(engine, protocol)
            };
            // The client never bound its socket: the system chose the adapter.
            let name = engine.local_address(socket.as_fd()).expect("local");
            core::assert_matches!(name, SocketName::Bluetooth(name) if name.device() == self.adapter);
            let name = engine.peer_address(socket.as_fd()).expect("peer");
            let SocketName::Bluetooth(name) = name else { panic!("another family") };
            assert_eq!(name.device(), self.peer);
            (socket, name)
        }

        /// Connects once the server listens and its radio answers.
        #[expect(clippy::panic, reason = "test helper: a server that never answers fails the test")]
        fn dial(&self, engine: &mut Engine<'_, Heap>, protocol: BluetoothProtocol) -> OwnedFd {
            for _ in 0..60 {
                let socket = created(bluetooth_socket(engine, protocol));
                #[cfg(target_os = "linux")]
                if protocol == BluetoothProtocol::L2cap {
                    set_incoming_mtu(&socket, CLIENT_MTU);
                }
                let _ticket = engine
                    .submit(SyscallOp::Connect {
                        target: socket.as_fd().into(),
                        address: endpoint(protocol, self.peer).into(),
                    })
                    .expect("connect");
                match only(engine).outcome {
                    TerminalOutcome::Completed(0) => return socket,
                    TerminalOutcome::Failed { .. } => thread::sleep(Duration::from_millis(500)),
                    other @ (TerminalOutcome::Completed(_) | TerminalOutcome::Canceled(_)) => {
                        panic!("connect: {other:?}")
                    }
                }
            }
            panic!("the server never answered")
        }
    }

    const fn endpoint(
        protocol: BluetoothProtocol,
        device: BluetoothDeviceAddress,
    ) -> BluetoothAddress {
        match protocol {
            BluetoothProtocol::Rfcomm => BluetoothAddress::rfcomm(device, CHANNEL),
            BluetoothProtocol::L2cap => BluetoothAddress::l2cap(device, PSM),
        }
        .expect("valid endpoint")
    }

    /// Sets the largest record this end accepts.
    #[cfg(target_os = "linux")]
    #[expect(unsafe_code, reason = "sets an option no typed API covers")]
    fn set_incoming_mtu(socket: &OwnedFd, mtu: u16) {
        use std::os::fd::AsRawFd as _;
        // `struct l2cap_options`: outgoing and incoming MTU, flush timeout,
        // mode, FCS and transmissions, window.
        let options: [u16; 6] = [0, mtu, 0xffff, 0x0100, 3, 63];
        let len = libc::socklen_t::try_from(size_of_val(&options)).expect("length");
        // SAFETY: the kernel reads `len` initialized bytes during the call.
        let result =
            unsafe { libc::setsockopt(socket.as_raw_fd(), 6, 1, options.as_ptr().cast(), len) };
        assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
    }

    fn carrier(peer: BluetoothAddress) -> Carrier<BluetoothAddress> {
        Carrier::new(peer, None, NonZeroUsize::MIN, AddressValidation::Handshake).expect("carrier")
    }

    #[expect(clippy::large_enum_variant, reason = "a test holds one at a time")]
    enum Link {
        Rfcomm(Local<BluetoothAddress>),
        L2cap(Records<BluetoothAddress>),
    }

    impl Link {
        #[expect(clippy::result_large_err, reason = "the carrier comes back intact")]
        fn new(
            carrier: Carrier<BluetoothAddress>,
            socket: &OwnedFd,
            protocol: BluetoothProtocol,
            adapter: BluetoothDeviceAddress,
        ) -> Result<Self, Carrier<BluetoothAddress>> {
            match protocol {
                BluetoothProtocol::Rfcomm => {
                    Local::rfcomm(carrier, socket.as_fd(), adapter).map(Self::Rfcomm)
                }
                BluetoothProtocol::L2cap => {
                    Records::l2cap(carrier, socket.as_fd(), adapter, TTL).map(Self::L2cap)
                }
            }
        }

        fn poll(&mut self, now: Instant) -> Option<Vec<u8>> {
            match self {
                Self::Rfcomm(link) => link.poll(now).expect("poll").map(<[u8]>::to_vec),
                Self::L2cap(link) => link.poll(now).expect("poll").map(<[u8]>::to_vec),
            }
        }

        fn sent(&mut self, count: usize, whole: usize) {
            match self {
                Self::Rfcomm(link) => link.written(count).expect("progress"),
                Self::L2cap(link) => {
                    assert_eq!(count, whole, "a record is sent whole");
                    link.advance().expect("advance");
                }
            }
        }

        /// Takes what it can from the front of `input`.
        fn receive(&mut self, now: Instant, input: &mut Vec<u8>) {
            while !input.is_empty() {
                let taken = match self {
                    Self::Rfcomm(link) => {
                        let peer = *link.peer();
                        link.receive_from(now, &peer, input, LocalRead::Bytes)
                    }
                    Self::L2cap(link) => link.receive(now, input).map(|()| input.len()),
                };
                match taken {
                    Ok(taken) => drop(input.drain(..taken)),
                    Err(error) => {
                        assert_eq!(error.kind(), ErrorKind::Busy);
                        return;
                    }
                }
            }
        }

        fn connection(&mut self) -> Option<&mut Connection> {
            let id: ConnectionId<'static> = match self {
                Self::Rfcomm(link) => link.connections().next(),
                Self::L2cap(link) => link.connections().next(),
            }?;
            match self {
                Self::Rfcomm(link) => link.connection(id),
                Self::L2cap(link) => link.connection(id),
            }
        }

        fn close(&mut self, now: Instant) {
            let reason = bytes::Bytes::new();
            match self {
                Self::Rfcomm(link) => link.close_all(now, VarInt::from_u32(0), &reason),
                Self::L2cap(link) => link.close_all(now, VarInt::from_u32(0), &reason),
            }
        }
    }

    /// Every pin but the right one returns the carrier intact.
    fn refuses_wrong_pins(role: &Role, socket: &OwnedFd, protocol: BluetoothProtocol) {
        let right = endpoint(protocol, role.peer);
        let other = match protocol {
            BluetoothProtocol::Rfcomm => BluetoothProtocol::L2cap,
            BluetoothProtocol::L2cap => BluetoothProtocol::Rfcomm,
        };
        let neighbour = match protocol {
            BluetoothProtocol::Rfcomm => BluetoothAddress::rfcomm(role.peer, CHANNEL - 1),
            BluetoothProtocol::L2cap => BluetoothAddress::l2cap(role.peer, PSM + 2),
        };
        let any = BluetoothDeviceAddress::ANY;
        for (peer, named, adapter) in [
            (right, protocol, role.peer),
            (right, protocol, any),
            (right, other, role.adapter),
            (neighbour.expect("endpoint"), protocol, role.adapter),
            (endpoint(protocol, role.adapter), protocol, role.adapter),
            (endpoint(other, role.peer), other, role.adapter),
        ] {
            let back = Link::new(carrier(peer), socket, named, adapter).err().expect("wrong pin");
            assert_eq!(*back.peer(), peer);
        }
        if protocol == BluetoothProtocol::L2cap {
            let adapter = role.adapter;
            let back = Records::l2cap(carrier(right), socket.as_fd(), adapter, Duration::ZERO);
            assert_eq!(*back.expect_err("no lifetime").peer(), right);
        }
    }

    /// An unconnected socket returns the carrier intact.
    pub(super) fn refuses(
        socket: &OwnedFd,
        protocol: BluetoothProtocol,
        adapter: BluetoothDeviceAddress,
    ) {
        let peer = endpoint(protocol, adapter);
        for adapter in [adapter, BluetoothDeviceAddress::ANY] {
            let back = Link::new(carrier(peer), socket, protocol, adapter).err().expect("no peer");
            assert_eq!(*back.peer(), peer);
        }
    }

    fn submit_recv(engine: &mut Engine<'_, Heap>, socket: &OwnedFd) {
        let buf = IoBuf::try_heap(crate::quic::PACKET_LIMIT + 1).expect("heap");
        let _ticket =
            engine.submit(SyscallOp::Recv { target: socket.as_fd().into(), buf }).expect("recv");
    }

    /// Drives one half until the client has its reply and has closed.
    /// Returns the longest chunk received.
    fn drive(
        engine: &mut Engine<'_, Heap>,
        socket: &OwnedFd,
        link: &mut Link,
        server: bool,
    ) -> usize {
        let start = Instant::now();
        let (mut input, mut longest) = (Vec::new(), 0);
        let (mut receiving, mut sending, mut ticking) = (false, None, false);
        let (mut queued, mut stream, mut datagram, mut closing) = (false, false, false, false);
        loop {
            let now = Instant::now();
            assert!(now.duration_since(start) < Duration::from_secs(60), "exchange timed out");
            link.receive(now, &mut input);
            if let Some(connection) = link.connection() {
                if !server && !queued && !connection.is_handshaking() {
                    let data = bytes::Bytes::from_static(b"carrier");
                    connection.datagrams().send(data, false).expect("datagram");
                    let id = connection.streams().open(quinn_proto::Dir::Uni).expect("open");
                    let mut writer = connection.send_stream(id);
                    assert_eq!(writer.write(&[7; 3000]).expect("write"), 3000);
                    writer.finish().expect("finish");
                    queued = true;
                }
                if let Some(data) = connection.datagrams().recv() {
                    assert_eq!(data.as_ref(), if server { &b"carrier"[..] } else { b"reply" });
                    datagram = true;
                }
                if server && !stream && finished_stream(connection) {
                    stream = true;
                }
                if server && stream && datagram && !queued {
                    let data = bytes::Bytes::from_static(b"reply");
                    connection.datagrams().send(data, false).expect("reply");
                    queued = true;
                }
                if server && queued && connection.is_closed() {
                    break;
                }
            }
            if !server && datagram && !closing {
                link.close(now);
                closing = true;
            }
            if sending.is_none() {
                if let Some(packet) = link.poll(now) {
                    let send =
                        SyscallOp::Send { target: socket.as_fd().into(), buf: filled(&packet) };
                    let _ticket = engine.submit(send).expect("send");
                    sending = Some(packet.len());
                } else if closing {
                    break;
                }
            }
            if !receiving && input.is_empty() {
                submit_recv(engine, socket);
                receiving = true;
            }
            if !ticking {
                let duration = Duration::from_millis(20);
                let _ticket = engine.submit(SyscallOp::Timeout { duration }).expect("tick");
                ticking = true;
            }
            let done = engine.wait().expect("wait").expect("in flight");
            if matches!(done.done, Done::Send(_)) {
                let whole = sending.take().expect("one send");
                let sent = usize::try_from(done.outcome.transferred()).expect("count");
                assert!(sent > 0, "send: {:?}", done.outcome);
                link.sent(sent, whole);
            } else if let Done::Recv(buf) = done.done {
                receiving = false;
                longest = longest.max(buf.as_slice().len());
                if buf.as_slice().is_empty() {
                    assert!(server && queued, "receive: {:?}", done.outcome);
                    break;
                }
                input.extend_from_slice(buf.as_slice());
            } else {
                core::assert_matches!(done.done, Done::Timeout);
                ticking = false;
            }
        }
        longest
    }

    /// Reads the client's stream and reports its end.
    fn finished_stream(connection: &mut Connection) -> bool {
        // The stream is accepted once and is the client's first.
        let _new = connection.streams().accept(quinn_proto::Dir::Uni);
        let id = quinn_proto::StreamId::new(quinn_proto::Side::Client, quinn_proto::Dir::Uni, 0);
        let mut reader = connection.recv_stream(id);
        let Ok(mut chunks) = reader.read(true) else { return false };
        let ended = loop {
            match chunks.next(usize::MAX) {
                Ok(Some(chunk)) => assert!(chunk.bytes.iter().all(|&byte| byte == 7)),
                Ok(None) => break true,
                Err(_) => break false,
            }
        };
        let _finished = chunks.finalize();
        ended
    }

    /// Two-way QUIC over both protocols on every primary, after a receive
    /// is cancelled. The L2CAP directions have different MTUs, and each end
    /// fills the other's.
    #[test]
    #[ignore = "requires a Bluetooth peer running its half"]
    fn a_bluetooth_link_carries_quic() {
        let role = Role::from_env();
        each(&POLLERS.map(|primary| primary | BackendMask::INLINE), |engine| {
            for protocol in [BluetoothProtocol::Rfcomm, BluetoothProtocol::L2cap] {
                let (socket, name) = role.connect(engine, protocol);
                refuses_wrong_pins(&role, &socket, protocol);

                let (client_config, server_config) = carrier_configs();
                let mut bound = if role.server {
                    Carrier::new(
                        name,
                        Some(server_config),
                        NonZeroUsize::MIN,
                        AddressValidation::Retry,
                    )
                    .expect("server")
                } else {
                    // The server speaks second: this receive has nothing to lose.
                    let buf = IoBuf::try_heap(8).expect("heap");
                    let ticket = engine
                        .submit(SyscallOp::Recv { target: socket.as_fd().into(), buf })
                        .expect("recv");
                    let _ticket = engine.cancel(ticket);
                    core::assert_matches!(only(engine).outcome, TerminalOutcome::Canceled(_));
                    carrier(endpoint(protocol, role.peer))
                };
                if !role.server {
                    bound
                        .connect(
                            Instant::now(),
                            client_config,
                            TransportConfig::default(),
                            "localhost",
                        )
                        .expect("connect");
                }
                let mut link =
                    Link::new(bound, &socket, protocol, role.adapter).expect("the right pin");
                let longest = drive(engine, &socket, &mut link, role.server);
                #[cfg(target_os = "linux")]
                if protocol == BluetoothProtocol::L2cap {
                    let limit = if role.server { 672 } else { CLIENT_MTU };
                    assert_eq!(longest, usize::from(limit), "a full segment");
                }
                #[cfg(not(target_os = "linux"))]
                assert!(longest > 0);
                // End the link's receive before the socket closes.
                rustix::net::shutdown(&socket, rustix::net::Shutdown::Both).ok();
                while engine.wait().expect("wait").is_some() {}
            }
        });
    }

    /// Losing a radio ends a pending receive, and the dead socket no longer
    /// binds a carrier. The next round reconnects. Each time both halves
    /// print `connected`, take one adapter down. Bring it back once its half
    /// prints `lost`: the other half may notice nothing before that.
    #[test]
    #[ignore = "requires a Bluetooth peer running its half and an adapter that goes away"]
    #[expect(clippy::print_stdout, reason = "tells the operator when to act")]
    fn losing_the_adapter_ends_the_path() {
        let role = Role::from_env();
        each(&POLLERS.map(|primary| primary | BackendMask::INLINE), |engine| {
            for protocol in [BluetoothProtocol::Rfcomm, BluetoothProtocol::L2cap] {
                let (socket, name) = role.connect(engine, protocol);
                assert!(Link::new(carrier(name), &socket, protocol, role.adapter).is_ok());
                println!("connected");
                submit_recv(engine, &socket);
                let outcome = only(engine).outcome;
                println!("lost: {outcome:?}");
                core::assert_matches!(
                    outcome,
                    TerminalOutcome::Completed(0) | TerminalOutcome::Failed { .. }
                );
                let back = Link::new(carrier(name), &socket, protocol, role.adapter);
                assert_eq!(*back.err().expect("no link").peer(), name);
            }
        });
    }
}
