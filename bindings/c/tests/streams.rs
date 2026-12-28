//! Operations with several completions: their items, their end, and the limits of the host.

use core::net::{Ipv4Addr, SocketAddr};
use core::num::NonZeroU32;
use core::time::Duration;
use std::io::{Read, Write};
use std::net::TcpStream;

use charon::engine::Config;
use charon::error::ErrorKind;
use charon::net::SocketName;
use charon::op::{SocketDomain, SocketType, TerminalOutcome};
use charon::options::SocketSetup;
use charon::stream::StreamKind;
use charon_c::host::{
    FileId, FileOperation, Finished, Host, HostError, Operation, OperationId, Output,
    SocketOperation,
};

const LIMIT: Option<Duration> = Some(Duration::from_secs(20));

fn next(host: &Host) -> Finished {
    host.wait(LIMIT).expect("a completion")
}

fn submit(host: &Host, operation: SocketOperation) {
    host.submit(Operation::Socket(operation), 7).expect("it starts");
}

fn done(host: &Host, operation: SocketOperation) -> Output {
    submit(host, operation);
    let finished = next(host);
    assert!(matches!(finished.outcome, TerminalOutcome::Completed(_)), "{finished:?}");
    assert!(!finished.more);
    finished.output
}

#[expect(clippy::disallowed_methods, reason = "a test may run out of memory")]
fn listener(host: &Host) -> (FileId, SocketAddr) {
    let (domain, kind) = (SocketDomain::Ipv4, SocketType::Stream);
    let setup = Box::new(SocketSetup::new());
    let Output::File(socket) = done(host, SocketOperation::Create { domain, kind, setup }) else {
        panic!("no socket")
    };
    let any = SocketName::Ip((Ipv4Addr::LOCALHOST, 0).into());
    done(host, SocketOperation::Bind(socket, any));
    done(host, SocketOperation::Listen(socket, 16));
    let Ok(SocketName::Ip(address)) = host.socket_name(socket, false) else { panic!("no name") };
    (socket, address)
}

const fn stream(kind: StreamKind, file: FileId, credit: u32) -> Operation {
    let credit = NonZeroU32::new(credit).expect("credit");
    Operation::Socket(SocketOperation::Stream { kind, file, credit })
}

fn start(host: &Host, kind: StreamKind, file: FileId, credit: u32) -> OperationId {
    host.submit(stream(kind, file, credit), 7).expect("it starts")
}

fn kind(refused: Result<impl core::fmt::Debug, HostError>) -> ErrorKind {
    match refused {
        Err(HostError::Engine(error)) => error.kind(),
        other => panic!("{other:?}"),
    }
}

fn connect(address: SocketAddr) -> TcpStream {
    let peer = TcpStream::connect(address).expect("a connection");
    peer.set_read_timeout(LIMIT).expect("a limit");
    // Small writes would wait for a delayed acknowledgement, on DragonFly for 100 ms.
    peer.set_nodelay(true).expect("no delay");
    peer
}

/// The peer of a new connection, and its socket in the host.
fn connection(host: &Host, address: SocketAddr) -> (TcpStream, FileId) {
    let peer = connect(address);
    let accepted = next(host);
    assert!(accepted.more, "{accepted:?}");
    assert_eq!(accepted.tag, 7);
    let Output::File(socket) = accepted.output else { panic!("{accepted:?}") };
    (peer, socket)
}

fn closed(mut peer: TcpStream) {
    // Closing a socket with unread data resets the connection.
    assert!(matches!(peer.read(&mut [0]), Ok(0) | Err(_)));
}

fn config() -> Config {
    Config::default().with_stream_buffers(8).with_stream_buffer_size(1024)
}

#[test]
fn a_stream_accepts_and_another_receives_until_the_peer_ends() {
    let host = Host::start(&config()).expect("an engine");
    let (socket, address) = listener(&host);
    let accepting = start(&host, StreamKind::Accept, socket, 16);

    // The stream alone does not keep the engine from requests, nor from other operations.
    host.submit(Operation::Sleep(Duration::from_millis(1)), 1).expect("a timer");
    assert_eq!(next(&host).tag, 1);

    let (first, _) = connection(&host, address);
    let (mut peer, socket) = connection(&host, address);
    host.cancel(accepting).expect("it runs");
    let end = next(&host);
    assert_eq!(end.id, accepting);
    assert!(!end.more && matches!(end.outcome, TerminalOutcome::Canceled(_)), "{end:?}");
    assert!(matches!(end.output, Output::None));

    start(&host, StreamKind::Recv, socket, 64);
    let mut received = Vec::new();
    for part in [&b"one"[..], b"two", &[3; 5000]] {
        peer.write_all(part).expect("a write");
    }
    drop(peer);
    let end = loop {
        let item = next(&host);
        if !item.more {
            break item;
        }
        received.extend_from_slice(item.output.bytes().expect("bytes"));
    };
    assert_eq!(end.outcome, TerminalOutcome::Completed(0));
    assert_eq!(received.len(), 5006);
    assert!(received.starts_with(b"onetwo"));
    host.detach(socket).expect("nothing uses it");
    drop(host);
    closed(first);
}

#[test]
fn a_receive_stream_needs_buffers() {
    let host = Host::start(&Config::default()).expect("an engine");
    let (socket, _) = listener(&host);
    let refused = host.submit(stream(StreamKind::Recv, socket, 1), 0);
    assert_eq!(kind(refused), ErrorKind::InvalidInput);
}

/// The stream ends when the engine has no place for another file. No place is lost.
#[test]
fn an_accept_stream_ends_when_no_file_fits() {
    let host = Host::start(&config().with_capacity(4)).expect("an engine");
    let (socket, address) = listener(&host);
    for _ in 0..3 {
        start(&host, StreamKind::Accept, socket, 16);
        let connections: Vec<_> = (0..3).map(|_| connection(&host, address)).collect();
        let end = next(&host);
        assert!(!end.more, "{end:?}");
        assert!(
            matches!(end.outcome, TerminalOutcome::Failed { error, .. }
                if error.kind() == ErrorKind::Busy),
            "{end:?}"
        );
        assert_eq!(kind(host.submit(stream(StreamKind::Accept, socket, 1), 0)), ErrorKind::Busy);
        for (peer, socket) in connections {
            host.detach(socket).expect("nothing uses it");
            closed(peer);
        }
    }
}

/// Bytes keep their order and none is lost, although the stream stops again and again.
#[test]
fn a_stream_goes_on_with_each_credit() {
    const BYTES: usize = 200_000;

    let host = Host::start(&config()).expect("an engine");
    let (socket, address) = listener(&host);
    start(&host, StreamKind::Accept, socket, 1);
    let (mut peer, socket) = connection(&host, address);
    let receiving = start(&host, StreamKind::Recv, socket, 1);
    let sent: Vec<u8> = (0..=250).cycle().take(BYTES).collect();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for part in sent.chunks(700) {
                peer.write_all(part).expect("a write");
            }
            peer.shutdown(std::net::Shutdown::Write).expect("an end");
        });
        let mut received = Vec::new();
        let end = loop {
            let item = next(&host);
            assert_eq!(item.id, receiving, "{item:?}");
            if !item.more {
                break item;
            }
            received.extend_from_slice(item.output.bytes().expect("bytes"));
            // Its end can be in the queue already.
            let given = host.credit(receiving, 1);
            assert!(given.is_ok() || kind(given) == ErrorKind::NotFound);
        };
        assert_eq!(end.outcome, TerminalOutcome::Completed(0));
        assert!(received == sent, "{} of {BYTES} bytes, or another order", received.len());
    });
    assert_eq!(kind(host.credit(receiving, 1)), ErrorKind::NotFound);
    assert_eq!(kind(host.cancel(receiving)), ErrorKind::NotFound);
}

/// A stream without credit gives no more, but keeps its file, and can be canceled.
#[test]
fn a_stream_without_credit_waits() {
    const CREDIT: u32 = 2;
    /// What can have arrived before the stream stops: a buffer each.
    const LATE: u32 = 8;
    const PARTS: u8 = 40;

    let host = Host::start(&config()).expect("an engine");
    let (listening, address) = listener(&host);
    let accepting = start(&host, StreamKind::Accept, listening, 1);
    let (mut peer, socket) = connection(&host, address);
    let receiving = start(&host, StreamKind::Recv, socket, CREDIT);
    for byte in 0..PARTS {
        peer.write_all(&[byte]).expect("a write");
        // So that most bytes arrive alone.
        std::thread::sleep(Duration::from_millis(1));
    }
    let waiting = connect(address);
    host.submit(Operation::Sleep(Duration::from_millis(20)), 1).expect("a timer");
    let mut items = 0;
    let timer = loop {
        let finished = next(&host);
        if finished.tag == 1 {
            break finished;
        }
        assert_eq!(finished.id, receiving, "{finished:?}");
        items += 1;
    };
    assert!(!timer.more);
    assert!((CREDIT..=CREDIT + LATE).contains(&items), "{items} items");
    assert_eq!(kind(host.detach(socket)), ErrorKind::Busy);
    assert_eq!(kind(host.detach(listening)), ErrorKind::Busy);
    let close = Operation::File(FileOperation::Close(socket));
    assert_eq!(kind(host.submit(close, 2)), ErrorKind::Busy);

    host.cancel(receiving).expect("it waits");
    let end = next(&host);
    assert!(!end.more && matches!(end.outcome, TerminalOutcome::Canceled(_)), "{end:?}");
    host.detach(socket).expect("nothing uses it");

    host.credit(accepting, 1).expect("it waits");
    let accepted = next(&host);
    assert!(matches!(accepted.output, Output::File(_)), "{accepted:?}");
    drop(host);
    closed(peer);
    closed(waiting);
}

/// New credit does not end a stream because others have all buffers. It goes on once one is free.
#[test]
fn a_stream_with_credit_waits_for_a_buffer() {
    let host = Host::start(&config().with_stream_buffers(1)).expect("an engine");
    let (listening, address) = listener(&host);
    start(&host, StreamKind::Accept, listening, 16);
    let (mut peer, socket) = connection(&host, address);
    let (_quiet, other) = connection(&host, address);

    let slow = start(&host, StreamKind::Recv, socket, 1);
    peer.write_all(b"one").expect("a write");
    let item = next(&host);
    assert_eq!((item.id, item.output.bytes()), (slow, Some(&b"one"[..])));
    // Its buffer is free once its operation in the engine has ended.
    let holder = loop {
        match host.submit(stream(StreamKind::Recv, other, 1), 7) {
            Ok(id) => break id,
            Err(error) => assert_eq!(kind(Err::<(), _>(error)), ErrorKind::Busy),
        }
        std::thread::yield_now();
    };
    host.credit(slow, 1).expect("it waits");
    peer.write_all(b"two").expect("a write");
    host.submit(Operation::Sleep(Duration::from_millis(20)), 1).expect("a timer");
    let mut item = next(&host);
    // io_uring lends a buffer only for data, so there the item comes before the timer.
    if item.tag == 1 {
        host.cancel(holder).expect("it runs");
        let end = next(&host);
        assert_eq!((end.id, end.more), (holder, false));
        item = next(&host);
    }
    assert_eq!((item.id, item.output.bytes()), (slow, Some(&b"two"[..])), "{item:?}");
}
