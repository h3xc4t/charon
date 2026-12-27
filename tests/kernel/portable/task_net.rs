#![expect(clippy::expect_used, reason = "failed fixture setup panics")]

use core::net::{Ipv4Addr, SocketAddr};
use core::time::Duration;
use std::net::Shutdown;

use super::{Datagrams, Incoming, Receiving, TcpListener, TcpStream, UdpSocket};
use crate::buf::{Heap, IoBuf};
use crate::engine::Config;
use crate::error::ErrorKind;
use crate::options::SocketOption;
use crate::process::ProcessControlBlock;
use crate::state::Unsubmitted;
use crate::task::io::{Chunks, Transfer};
use crate::task::test_support::local;
use crate::task::{EngineThread, Handle};

static PCB: ProcessControlBlock = ProcessControlBlock::new();

const LOCAL: SocketAddr = SocketAddr::new(core::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

fn start(capacity: u32, files: u32) -> EngineThread {
    let config = Config { capacity, ..Config::default() }.with_registered_files(files);
    EngineThread::start(&PCB, &config).expect("engine")
}

fn filled(bytes: &[u8]) -> IoBuf<Heap, Unsubmitted> {
    let mut buf = IoBuf::try_heap(bytes.len()).expect("buffer");
    buf.put_slice(bytes);
    buf
}

fn room(capacity: usize) -> IoBuf<Heap, Unsubmitted> {
    IoBuf::try_heap(capacity).expect("buffer")
}

async fn pair(handle: &Handle) -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind(handle, LOCAL).await.expect("listener");
    let client = TcpStream::connect(handle, listener.local_addr()).await.expect("client");
    let server = listener.accept().await.expect("server");
    (client, server)
}

#[test]
fn tasks_can_be_spawned_with_them() {
    fn sent<T: Send + 'static>(_: Option<T>) {}
    fn sendable<T: Send>(_: T) {}
    sent::<TcpListener>(None);
    sent::<Incoming<TcpStream>>(None);
    sent::<Chunks<TcpStream>>(None);
    sent::<UdpSocket>(None);
    sent::<Datagrams>(None);
    sent::<Transfer>(None);
    sent::<Receiving>(None);
    let engine = start(8, 8);
    let handle = engine.handle();
    sendable(TcpStream::connect(&handle, LOCAL));
    sendable(TcpListener::bind(&handle, LOCAL));
    sendable(pair(&handle));
}

#[test]
#[cfg_attr(
    all(target_os = "macos", not(darwin_msg_nosignal)),
    ignore = "sockets send from deployment target 11 on"
)]
fn a_connection_carries_bytes_both_ways() {
    let engine = start(8, 8);
    let handle = engine.handle();
    local(async {
        let (client, server) = pair(&handle).await;
        assert_eq!(client.peer_addr(), server.local_addr());
        assert_eq!(client.local_addr(), server.peer_addr());
        client.set_option(SocketOption::TcpNoDelay(true)).await.expect("option");

        client.write_all(filled(b"ferry")).await.expect("sent");
        let (count, buf) = server.read(room(9)).await.expect("received");
        assert_eq!((count, buf.as_slice()), (5, &b"ferry"[..]));
        server.write_all(filled(b"obol")).await.expect("sent");
        assert_eq!(client.read(buf.reset()).await.expect("received").1.as_slice(), b"obol");

        client.shutdown(Shutdown::Write).await.expect("shut down");
        assert_eq!(server.read(room(9)).await.expect("the end").0, 0);
    });
}

#[test]
#[cfg_attr(
    all(target_os = "macos", not(darwin_msg_nosignal)),
    ignore = "sockets send from deployment target 11 on"
)]
fn all_bytes_arrive_although_the_peer_is_slow() {
    const LEN: usize = 4 << 20;
    let engine = start(8, 8);
    let handle = engine.handle();
    let bytes: Vec<u8> = (0..LEN).map(|at| (at % 251).to_le_bytes()[0]).collect();
    let (client, server) = local(pair(&handle));
    let received = std::thread::scope(|scope| {
        scope.spawn(|| {
            let whole = local(client.write_all(filled(&bytes))).expect("sent");
            assert_eq!(whole.as_slice(), &bytes[..]);
            local(client.shutdown(Shutdown::Write)).expect("shut down");
        });
        local(async {
            let mut received = Vec::new();
            let mut chunks = server.received(64 << 10);
            while let Some(chunk) = chunks.next().await {
                received.extend_from_slice(chunk.expect("chunk").as_slice());
            }
            received
        })
    });
    assert!(received == bytes);
}

#[test]
#[cfg_attr(
    all(target_os = "macos", not(darwin_msg_nosignal)),
    ignore = "sockets send from deployment target 11 on"
)]
fn an_abandoned_wait_for_a_chunk_loses_nothing() {
    let engine = start(8, 8);
    let handle = engine.handle();
    local(async {
        let (client, server) = pair(&handle).await;
        let mut chunks = server.received(9);
        let short = Duration::from_millis(5);
        let ended = handle.timeout(short, chunks.next()).await.expect_err("nothing sent");
        assert_eq!(ended.kind(), ErrorKind::TimedOut);
        client.write_all(filled(b"ferry")).await.expect("sent");
        // The read of the abandoned future gets the bytes.
        handle.sleep(short).await.expect("slept");
        let chunk = chunks.next().await.expect("a chunk").expect("received");
        assert_eq!(chunk.as_slice(), b"ferry");
        drop(client);
        assert!(chunks.next().await.is_none());
        assert!(chunks.next().await.is_none());
    });
}

#[test]
fn a_listener_accepts_one_connection_after_the_other() {
    let engine = start(8, 8);
    let handle = engine.handle();
    local(async {
        let listener = TcpListener::bind(&handle, LOCAL).await.expect("listener");
        let mut incoming = listener.incoming();
        let waited = handle.timeout(Duration::from_millis(5), incoming.next()).await;
        assert_eq!(waited.expect_err("nobody connects").kind(), ErrorKind::TimedOut);
        for _ in 0..10 {
            let client = TcpStream::connect(&handle, listener.local_addr()).await.expect("client");
            let server = incoming.next().await.expect("open").expect("accepted");
            assert_eq!(server.peer_addr(), client.local_addr());
        }
    });
}

#[test]
fn nothing_is_accepted_without_a_place_for_it() {
    let engine = start(8, 2);
    let handle = engine.handle();
    local(async {
        let listener = TcpListener::bind(&handle, LOCAL).await.expect("listener");
        let client = TcpStream::connect(&handle, listener.local_addr()).await.expect("client");
        let refused = listener.accept().await.expect_err("no place");
        assert_eq!(refused.error.kind(), ErrorKind::LimitReached);
        let refused = TcpStream::connect(&handle, listener.local_addr()).await;
        assert_eq!(refused.expect_err("no place").error.kind(), ErrorKind::LimitReached);
        let local = client.local_addr();
        drop(client);
        // The place is free once the engine has closed the client.
        let server = loop {
            match listener.accept().await {
                Ok(server) => break server,
                Err(failure) => assert_eq!(failure.error.kind(), ErrorKind::LimitReached),
            }
            handle.sleep(Duration::from_millis(1)).await.expect("slept");
        };
        assert_eq!(server.peer_addr(), local);
    });
}

#[test]
fn a_full_engine_gives_the_buffer_back() {
    let engine = start(1, 8);
    let handle = engine.handle();
    let (client, _server) = local(pair(&handle));
    let waiting = client.read(room(1));
    let refused = local(client.write(filled(b"ferry"))).expect_err("full");
    assert_eq!(refused.error.kind(), ErrorKind::Busy);
    assert_eq!(refused.buf.expect("buffer").as_slice(), b"ferry");
    waiting.cancel();
    let canceled = local(waiting).expect_err("canceled");
    assert_eq!(canceled.error.kind(), ErrorKind::Canceled);
    assert_eq!(canceled.buf.expect("buffer").capacity(), 1);
}

#[test]
fn nobody_listens() {
    let engine = start(8, 8);
    let unused = std::net::TcpListener::bind(LOCAL).expect("listener");
    let address = unused.local_addr().expect("address");
    drop(unused);
    let refused = local(TcpStream::connect(&engine.handle(), address)).expect_err("nobody");
    assert_eq!(refused.error.kind(), ErrorKind::ConnectionRefused);
}

#[test]
fn streams_end_with_the_engine() {
    let engine = start(8, 8);
    let handle = engine.handle();
    let (mut incoming, mut chunks) = local(async {
        let (client, _server) = pair(&handle).await;
        let listener = TcpListener::bind(&handle, LOCAL).await.expect("listener");
        (listener.incoming(), client.received(1))
    });
    drop(engine);
    let failure = local(incoming.next()).expect("an error").expect_err("no engine");
    assert_eq!(failure.error.kind(), ErrorKind::Canceled);
    assert!(local(incoming.next()).is_none());
    // The server was dropped, so the end may have come before that of the engine.
    if let Some(chunk) = local(chunks.next()) {
        assert_eq!(chunk.expect_err("no engine").error.kind(), ErrorKind::Canceled);
    }
    assert!(local(chunks.next()).is_none());
}

#[test]
#[cfg_attr(
    all(target_os = "macos", not(darwin_msg_nosignal)),
    ignore = "sockets send from deployment target 11 on"
)]
fn datagrams_keep_their_bounds_and_sender() {
    let engine = start(8, 8);
    let handle = engine.handle();
    local(async {
        let one = UdpSocket::bind(&handle, LOCAL).await.expect("socket");
        let other = UdpSocket::bind(&handle, LOCAL).await.expect("socket");
        let mut datagrams = other.datagrams(4);
        for (payload, truncated) in [(&b"oar"[..], false), (b"", false), (b"ferry", true)] {
            let sent = one.send_to(filled(payload), other.local_addr()).await.expect("sent");
            assert_eq!((sent.0, sent.1.as_slice()), (payload.len(), payload));
            let received = datagrams.next().await.expect("open").expect("received");
            assert_eq!(received.buf.as_slice(), payload.get(..4).unwrap_or(payload));
            assert_eq!(received.message.source, Some(one.local_addr()));
            assert_eq!(received.message.payload_truncated, truncated);
        }
    });
}

#[test]
#[cfg_attr(
    all(target_os = "macos", not(darwin_msg_nosignal)),
    ignore = "sockets send from deployment target 11 on"
)]
fn a_connected_socket_needs_no_address() {
    let engine = start(8, 8);
    let handle = engine.handle();
    local(async {
        let other = UdpSocket::bind(&handle, LOCAL).await.expect("socket");
        let socket = std::net::UdpSocket::bind(LOCAL).expect("socket");
        socket.connect(other.local_addr()).expect("connected");
        let one = UdpSocket::from_std(&handle, socket).await.expect("registered");
        one.send(filled(b"obol")).await.expect("sent");
        let received = other.receive(room(9)).await.expect("received");
        assert_eq!(received.buf.as_slice(), b"obol");
    });
}

#[test]
fn a_socket_without_a_peer_comes_back() {
    let engine = start(8, 8);
    let listener = std::net::TcpListener::bind(LOCAL).expect("listener");
    #[cfg(unix)]
    let socket = std::net::TcpStream::from(std::os::fd::OwnedFd::from(listener));
    #[cfg(windows)]
    let socket = std::net::TcpStream::from(std::os::windows::io::OwnedSocket::from(listener));
    let (error, _socket) =
        local(TcpStream::from_std(&engine.handle(), socket)).expect_err("not connected");
    assert_eq!(error.kind(), ErrorKind::NotConnected);
}

mod unix {
    use super::super::{UnixListener, UnixStream};
    use super::{ErrorKind, filled, local, room, start};
    #[cfg(unix)]
    use crate::backend::BackendMask;
    use crate::engine::Config;
    use crate::net::{SocketName, UnixAddress};
    #[cfg(unix)]
    use crate::task::Handle;
    #[cfg(unix)]
    use portable_atomic::{AtomicU32, Ordering};

    #[test]
    #[cfg_attr(
        all(target_os = "macos", not(darwin_msg_nosignal)),
        ignore = "sockets send from deployment target 11 on"
    )]
    fn a_pair_carries_bytes() {
        let engine = start(8, 8);
        let handle = engine.handle();
        local(async {
            let (one, other) = UnixStream::pair(&handle).await.expect("pair");
            if let SocketName::Unix(address) = one.peer_addr() {
                let path = std::path::Path::new(str::from_utf8(address.name()).expect("UTF-8"));
                assert!(cfg!(windows) && !path.exists());
            } else {
                assert_eq!(one.peer_addr(), SocketName::Unnamed);
            }
            one.write_all(filled(b"ferry")).await.expect("sent");
            assert_eq!(other.read(room(9)).await.expect("received").1.as_slice(), b"ferry");
            other.write_all(filled(b"obol")).await.expect("sent");
            assert_eq!(one.read(room(9)).await.expect("received").1.as_slice(), b"obol");
            drop(other);
            assert_eq!(one.read(room(9)).await.expect("the end").0, 0);
        });
    }

    #[cfg(unix)]
    #[test]
    fn a_unix_datagram_tells_its_sender_and_whether_it_was_cut() {
        use super::super::UnixDatagram;

        let engine = start(8, 8);
        let handle = engine.handle();
        let path = |end: &str| {
            std::env::temp_dir().join(format!("charon-dg-{end}-{}", std::process::id()))
        };
        let (from, to) = (path("a"), path("b"));
        let sender = std::os::unix::net::UnixDatagram::bind(&from).expect("sender");
        let receiver = std::os::unix::net::UnixDatagram::bind(&to).expect("receiver");
        sender.connect(&to).expect("connected");
        local(async {
            let receiver = UnixDatagram::from_std(&handle, receiver).await.expect("registered");
            let expect = async |room_for, text: &[u8], is_cut, sender: Option<UnixAddress>| {
                let datagram = receiver.receive_from(room(room_for)).await.expect("received");
                assert_eq!(datagram.buf.as_slice(), text);
                assert_eq!((datagram.is_cut, datagram.sender), (is_cut, sender));
            };
            let named = Some(UnixAddress::path(&from).expect("address"));
            sender.send(b"ferry").expect("sent");
            expect(3, b"fer", true, named).await;
            // The engine waits for each of these.
            for _ in 0..3 {
                let mut expected = core::pin::pin!(expect(4, b"obol", false, named));
                let mut context = core::task::Context::from_waker(core::task::Waker::noop());
                assert!(expected.as_mut().poll(&mut context).is_pending());
                handle.sleep(core::time::Duration::from_millis(5)).await.expect("slept");
                sender.send(b"obol").expect("sent");
                expected.await;
            }
            let nameless = std::os::unix::net::UnixDatagram::unbound().expect("socket");
            nameless.send_to(b"styx", &to).expect("sent");
            expect(9, b"styx", false, None).await;
            // Both ways to receive take turns.
            sender.send(b"one").expect("sent");
            assert_eq!(receiver.receive(room(9)).await.expect("received").1.as_slice(), b"one");
            sender.send(b"two").expect("sent");
            expect(9, b"two", false, named).await;
            let refused = receiver.receive_from(room(0)).await.expect_err("no room");
            assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
        });
        for file in [from, to] {
            std::fs::remove_file(file).expect("removed");
        }
    }

    #[cfg(unix)]
    const RACES: u32 = 5_000;

    /// Sends each datagram as soon as the one before it was received.
    #[cfg(unix)]
    fn answer(sender: &std::os::unix::net::UnixDatagram, taken: &AtomicU32) {
        for number in 0..RACES {
            while taken.load(Ordering::Acquire) != number {
                core::hint::spin_loop();
            }
            sender.send(&number.to_ne_bytes()).expect("sent");
        }
    }

    #[cfg(unix)]
    async fn drain(handle: &Handle, receiver: std::os::unix::net::UnixDatagram, taken: &AtomicU32) {
        let receiver =
            super::super::UnixDatagram::from_std(handle, receiver).await.expect("registered");
        for number in 0..RACES {
            let datagram = receiver.receive_from(room(4)).await.expect("received");
            assert_eq!(datagram.buf.as_slice(), number.to_ne_bytes());
            taken.fetch_add(1, Ordering::Release);
        }
    }

    /// Each datagram arrives about when the engine starts to wait for it.
    #[cfg(unix)]
    #[test]
    fn a_unix_datagram_that_races_the_wait_ends_it() {
        let backends = [
            BackendMask::all(),
            #[cfg(target_os = "linux")]
            BackendMask::LINUX_EPOLL,
        ];
        for mask in backends {
            let config = Config::default().with_backends(mask);
            let engine = crate::task::EngineThread::start(&super::PCB, &config).expect("engine");
            let (sender, receiver) = std::os::unix::net::UnixDatagram::pair().expect("pair");
            let taken = AtomicU32::new(0);
            std::thread::scope(|scope| {
                let sending =
                    std::thread::Builder::new().spawn_scoped(scope, || answer(&sender, &taken));
                sending.expect("thread");
                local(drain(&engine.handle(), receiver, &taken));
            });
        }
    }

    #[cfg(unix)]
    #[test]
    #[cfg_attr(
        all(target_os = "macos", not(darwin_msg_nosignal)),
        ignore = "sockets send from deployment target 11 on"
    )]
    fn unix_datagrams_keep_their_bounds() {
        use super::super::UnixDatagram;

        let engine = start(8, 8);
        let handle = engine.handle();
        local(async {
            let (one, other) = UnixDatagram::pair(&handle).await.expect("pair");
            for datagram in [&b"ferry"[..], b"obol"] {
                one.send(filled(datagram)).await.expect("sent");
            }
            assert_eq!(other.receive(room(3)).await.expect("received").1.as_slice(), b"fer");
            assert_eq!(other.receive(room(9)).await.expect("received").1.as_slice(), b"obol");
        });
    }

    #[test]
    #[cfg_attr(
        all(target_os = "macos", not(darwin_msg_nosignal)),
        ignore = "sockets send from deployment target 11 on"
    )]
    fn a_path_needs_the_opt_in() {
        use crate::quirks::Quirks;

        let path = std::env::temp_dir().join(format!("charon-task-{}", std::process::id()));
        let address = UnixAddress::path(&path).expect("address");
        let plain = start(8, 8);
        let refused = local(UnixStream::connect(&plain.handle(), address)).expect_err("refused");
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);

        let config = Config::default().with_quirks(Quirks::UNIX_PATH_CONNECT_MAY_BLOCK);
        let engine = crate::task::EngineThread::start(&super::PCB, &config).expect("engine");
        let handle = engine.handle();
        local(async {
            let listener = UnixListener::bind(&handle, &path).await.expect("listener");
            assert_eq!(listener.local_addr(), SocketName::Unix(address));
            let client = UnixStream::connect(&handle, address).await.expect("client");
            let server = listener.incoming().next().await.expect("open").expect("accepted");
            client.write_all(filled(b"obol")).await.expect("sent");
            assert_eq!(server.read(room(9)).await.expect("received").1.as_slice(), b"obol");
        });
        std::fs::remove_file(&path).expect("removed");
    }
}
