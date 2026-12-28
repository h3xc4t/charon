//! Sends whose bytes the kernel reads in place.
#![cfg(unix)]
#![expect(clippy::disallowed_macros, reason = "a test may run out of memory")]

use core::net::{Ipv4Addr, SocketAddr};
use core::time::Duration;
use std::fs::File;
use std::io::Read;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::fd::OwnedFd;

use charon::engine::Config;
use charon::error::ErrorKind;
use charon::op::{SyscallOpKind, TerminalOutcome};
use charon::quirks::Quirks;
use charon_c::host::{
    FileId, Finished, Host, HostError, Operation, SendDetails, SocketOperation, copy,
};

const LIMIT: Option<Duration> = Some(Duration::from_secs(20));
const HOME: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 0);

/// Runs the test in both settings. Without the quirk only an engine with the opcode sends.
fn each_setting(kind: SyscallOpKind, test: impl Fn(&Host, bool)) {
    for quirks in [Quirks::default(), Quirks::COPY_ZERO_COPY_SEND] {
        let host = Host::start(&Config::default().with_quirks(quirks)).expect("an engine");
        let sends = host.supports(kind);
        test(&host, sends);
    }
}

fn attach(host: &Host, socket: OwnedFd) -> FileId {
    host.attach(File::from(socket)).expect("a place")
}

/// The end of the operation, or None if the engine refused it as unsupported.
fn run(host: &Host, sends: bool, operation: SocketOperation) -> Option<Finished> {
    match host.submit(Operation::Socket(operation), 7) {
        Ok(_) => {
            assert!(sends, "supports() said no");
            Some(host.wait(LIMIT).expect("a completion"))
        }
        Err(HostError::Engine(error)) if !sends => {
            assert_eq!(error.kind(), ErrorKind::Unsupported);
            None
        }
        Err(refused) => panic!("{refused:?}"),
    }
}

#[test]
fn a_stream_gets_the_bytes() {
    each_setting(SyscallOpKind::SendZeroCopy, |host, sends| {
        let listener = TcpListener::bind(HOME).expect("a listener");
        let client = TcpStream::connect(listener.local_addr().expect("its address")).expect("it");
        let (mut server, _) = listener.accept().expect("the client");
        server.set_read_timeout(LIMIT).expect("a limit");
        // NetBSD and OpenBSD take no blocking socket (docs/quirks.md, socket identity).
        client.set_nonblocking(true).expect("a mode");
        let socket = attach(host, client.into());
        let data: Vec<u8> = (0..60_000_u32).map(|at| at.to_le_bytes()[0]).collect();
        let send = SocketOperation::SendZeroCopy(socket, copy(&data).expect("memory"));
        let Some(ended) = run(host, sends, send) else { return };
        let TerminalOutcome::Completed(count) = ended.outcome else { panic!("{ended:?}") };
        let mut got = vec![0; usize::try_from(count).expect("a length")];
        server.read_exact(&mut got).expect("the bytes");
        assert!(count > 0 && data.starts_with(&got));
    });
}

#[test]
fn a_datagram_arrives_whole_with_and_without_an_address() {
    each_setting(SyscallOpKind::SendMsgZeroCopy, |host, sends| {
        let [from, to] = [(); 2].map(|()| UdpSocket::bind(HOME).expect("a socket"));
        to.set_read_timeout(LIMIT).expect("a limit");
        let address: SocketAddr = to.local_addr().expect("its address");
        from.connect(address).expect("a peer");
        from.set_nonblocking(true).expect("a mode");
        let socket = attach(host, from.into());
        for (data, address) in [(&b"hello"[..], None), (b"", None), (b"again", Some(address))] {
            // The BSDs and macOS refuse an address on a connected socket.
            if address.is_some() && !cfg!(target_os = "linux") {
                continue;
            }
            let send = SocketOperation::SendMessage {
                socket,
                buf: copy(data).expect("memory"),
                to: address,
                details: SendDetails { zero_copy: true, ..SendDetails::default() },
            };
            let Some(ended) = run(host, sends, send) else { return };
            assert!(matches!(ended.outcome, TerminalOutcome::Completed(_)), "{ended:?}");
            let mut room = [0; 100];
            let count = to.recv(&mut room).expect("a datagram");
            assert_eq!(room.get(..count), Some(data));
        }
    });
}
