//! Open files that travel over a Unix-domain socket.
#![cfg(unix)]
#![expect(clippy::disallowed_macros, reason = "a test may run out of memory")]

use core::time::Duration;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

use charon::engine::Config;
use charon::error::ErrorKind;
use charon::op::TerminalOutcome;
use charon::quirks::Quirks;
use charon_c::host::{FileId, Finished, Host, HostError, Operation, Output, SocketOperation};

const LIMIT: Option<Duration> = Some(Duration::from_secs(20));

fn host(capacity: u32) -> Host {
    let quirks = Quirks::RECV_HANDLES_LATE_CLOEXEC;
    Host::start(&Config::default().with_capacity(capacity).with_quirks(quirks)).expect("an engine")
}

fn run(host: &Host, operation: SocketOperation) -> Finished {
    host.submit(Operation::Socket(operation), 7).expect("it starts");
    host.wait(LIMIT).expect("a completion")
}

fn attach(host: &Host, socket: UnixStream) -> FileId {
    host.attach(File::from(std::os::fd::OwnedFd::from(socket))).expect("a place")
}

fn sockets(host: &Host) -> (FileId, FileId) {
    let (one, other) = UnixStream::pair().expect("a pair");
    (attach(host, one), attach(host, other))
}

fn send(host: &Host, socket: FileId, marker: u8, files: Vec<FileId>) {
    let sent = run(host, SocketOperation::SendFiles { socket, marker, files });
    assert!(matches!(sent.outcome, TerminalOutcome::Completed(_)), "{sent:?}");
}

fn kind<T: core::fmt::Debug>(refused: Result<T, HostError>) -> ErrorKind {
    match refused {
        Err(HostError::Engine(error)) => error.kind(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn received_files_work_and_the_end_brings_none() {
    let host = host(16);
    let (from, to) = sockets(&host);
    let (mut peer, passed) = UnixStream::pair().expect("a pair");
    peer.set_read_timeout(LIMIT).expect("a limit");
    let passed = attach(&host, passed);
    send(&host, from, 200, vec![passed, passed]);
    host.detach(passed).expect("the files stay ours");
    let received = run(&host, SocketOperation::ReceiveFiles(to, 5));
    assert!(matches!(received.outcome, TerminalOutcome::Completed(1)), "{received:?}");
    let Output::Files { marker: Some(200), files } = received.output else { panic!("no files") };
    let &[first, second] = files.as_slice() else { panic!("{files:?}") };
    host.detach(first).expect("it is open");
    let data = charon_c::host::copy(b"hello").expect("memory");
    run(&host, SocketOperation::Send(second, data));
    let mut hello = [0; 5];
    peer.read_exact(&mut hello).expect("the bytes");
    assert_eq!(&hello, b"hello");
    host.detach(second).expect("it is open");
    assert_eq!(peer.read(&mut hello).expect("the end"), 0, "every copy is closed");

    host.detach(from).expect("it is open");
    let end = run(&host, SocketOperation::ReceiveFiles(to, 5));
    assert!(matches!(end.outcome, TerminalOutcome::Completed(0)), "{end:?}");
    assert!(matches!(end.output, Output::Files { marker: None, ref files } if files.is_empty()));
}

#[test]
fn more_files_than_allowed_are_closed() {
    let host = host(8);
    let (from, to) = sockets(&host);
    let (mut peer, passed) = UnixStream::pair().expect("a pair");
    peer.set_read_timeout(LIMIT).expect("a limit");
    let passed = attach(&host, passed);
    send(&host, from, 0, vec![passed; 3]);
    host.detach(passed).expect("it is open");
    let received = run(&host, SocketOperation::ReceiveFiles(to, 2));
    assert!(
        matches!(received.outcome, TerminalOutcome::Failed { error, .. }
            if error.kind() == ErrorKind::LimitReached),
        "{received:?}"
    );
    assert_eq!(peer.read(&mut [0]).expect("the end"), 0, "every copy is closed");
    // The places are free again: 2 of 8 are taken.
    send(&host, from, 1, vec![from]);
    let received = run(&host, SocketOperation::ReceiveFiles(to, 6));
    assert_eq!(received.output.received().len(), 1);
}

#[test]
fn a_refused_or_canceled_receive_frees_its_places() {
    let host = host(8);
    let (from, to) = sockets(&host);
    let receive = |most| host.submit(Operation::Socket(SocketOperation::ReceiveFiles(to, most)), 7);
    for most in [0, 17] {
        assert_eq!(kind(receive(most)), ErrorKind::InvalidInput);
    }
    assert_eq!(kind(receive(7)), ErrorKind::Busy);
    for _ in 0..3 {
        let id = receive(6).expect("it starts");
        assert_eq!(kind(receive(1)), ErrorKind::Busy);
        host.cancel(id).expect("it runs");
        let canceled = host.wait(LIMIT).expect("a completion");
        assert!(matches!(canceled.outcome, TerminalOutcome::Canceled(_)), "{canceled:?}");
    }
    let start = |files| {
        let marker = 0;
        host.submit(
            Operation::Socket(SocketOperation::SendFiles { socket: from, marker, files }),
            7,
        )
    };
    assert_eq!(kind(start(vec![])), ErrorKind::InvalidInput);
    assert_eq!(kind(start(vec![to; 17])), ErrorKind::InvalidInput);
    assert_eq!(kind(start(vec![FileId(99)])), ErrorKind::BadDescriptor);
}

#[test]
fn a_message_without_files_has_its_byte() {
    let host = host(8);
    let (mut from, to) = UnixStream::pair().expect("a pair");
    let to = attach(&host, to);
    from.write_all(b"x").expect("room");
    let received = run(&host, SocketOperation::ReceiveFiles(to, 1));
    assert!(
        matches!(received.output, Output::Files { marker: Some(b'x'), files } if files.is_empty())
    );
}

#[test]
#[cfg(any(target_vendor = "apple", target_os = "solaris"))]
fn a_receive_needs_its_quirk() {
    use charon::op::SyscallOpKind;

    let host = Host::start(&Config::default()).expect("an engine");
    assert!(host.supports(SyscallOpKind::SendHandles));
    assert!(!host.supports(SyscallOpKind::RecvHandles));
    let (_, to) = sockets(&host);
    let receive = Operation::Socket(SocketOperation::ReceiveFiles(to, 1));
    assert_eq!(kind(host.submit(receive, 7)), ErrorKind::Unsupported);
}
