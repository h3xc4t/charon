//! Accept, receive and read streams, native or served from one-shot kinds.

use std::net::TcpStream;

use super::*;

#[cfg(target_os = "linux")]
pub(crate) const STREAM_CASES: &[(BackendMask, bool)] =
    &[(URING, false), (URING, true), (EPOLL, false)];
#[cfg(any(kqueue, event_ports))]
pub(crate) const STREAM_CASES: &[(BackendMask, bool)] = &[(POLLER, false)];
#[cfg(kqueue)]
const POLLER: BackendMask = KQUEUE;
#[cfg(event_ports)]
const POLLER: BackendMask = EVENT_PORTS;

#[cfg(target_os = "linux")]
pub(crate) fn force_fallback(engine: &mut Engine<'_, Heap>, kind: SyscallOpKind, emulated: bool) {
    if emulated {
        engine.decline_on_uring(kind);
    }
}

#[cfg(any(kqueue, event_ports))]
pub(crate) const fn force_fallback(_: &mut Engine<'_, Heap>, _: SyscallOpKind, _: bool) {}

/// Waits for the next event of a receive stream and returns what it
/// carried: `Some(bytes)` for a received item, `None` for `Ended`.
pub(crate) fn next_recv(
    engine: &mut Engine<'_, Heap>,
) -> (bool, Option<Vec<u8>>, Option<TerminalOutcome>) {
    let ev = engine.wait_stream_event().expect("wait").expect("event");
    assert!(!matches!(ev.item, StreamItem::Accept(_)), "accept item on a receive stream");
    let bytes = match ev.item {
        StreamItem::Recv(buf) => {
            assert_eq!(
                buf.is_empty(),
                buf.buf_id().is_none(),
                "only an empty item holds no buffer"
            );
            Some(buf.as_slice().to_vec())
        }
        StreamItem::Ended | StreamItem::Accept(_) => None,
    };
    (ev.more, bytes, ev.terminal)
}

#[test]
fn accept_stream_accepts_multiple_cancels_cleanly_and_falls_back() {
    use rustix::net::sockopt;

    use crate::options::AcceptFlags;

    let mut setup = AcceptSetup::new();
    setup.common.flags = AcceptFlags::NODELAY;

    for &(backends, emulated) in STREAM_CASES {
        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            force_fallback(engine, SyscallOpKind::AcceptMultishot, emulated);
            let (listener, address) = listener();
            let id = engine.register(listener).expect("register listener");
            let ticket =
                engine.submit_accept_stream(id.into(), Some(setup)).expect("accept stream");
            assert_eq!(ticket.kind(), StreamKind::Accept);
            // `wait()` returns `Idle` because no single-shot ops are in flight.
            assert!(engine.wait().expect("wait single-shot").is_none());

            let mut clients = Vec::new();
            for _ in 0..3 {
                let client = TcpStream::connect(address).expect("connect");
                clients.push(client);
                let ev = engine.wait_stream_event().expect("wait stream").expect("event");
                assert_eq!(ev.id, ticket.id());
                assert!(ev.more);
                assert!(!ev.is_terminal());
                let StreamItem::Accept(accepted) = ev.item else {
                    panic!("expected StreamItem::Accept");
                };
                assert_eq!(sockopt::tcp_nodelay(&accepted), Ok(true));
            }

            // Cancelling ends the stream with a terminal event and frees the registration.
            let _canceling = engine.cancel_stream(ticket);
            {
                let end = engine.wait_stream_event().expect("wait cancel").expect("terminal event");
                assert!(end.is_terminal());
                assert!(!end.more);
                core::assert_matches!(end.item, StreamItem::Ended);
                core::assert_matches!(end.terminal, Some(TerminalOutcome::Canceled(_)));
            }
            drop(engine.unregister(id).expect("unregister after stream ended"));
        })
        .expect("engine");
    }

    each(&[POOL], |engine| {
        let (listener, _) = listener();
        let err = engine
            .submit_accept_stream(listener.as_fd().into(), None)
            .expect_err("pool cannot accept");
        assert_eq!(err.kind(), ErrorKind::Unsupported);
    });
}

/// `wait_event` returns for a stream, an operation and another thread, also while the stream
/// is all that runs.
#[test]
fn one_wait_serves_streams_operations_and_wakeups() {
    for &(backends, emulated) in STREAM_CASES {
        Engine::<Heap>::scope(&PCB, &config(backends), |engine| {
            force_fallback(engine, SyscallOpKind::AcceptMultishot, emulated);
            core::assert_matches!(engine.wait_event().expect("wait"), Activity::Idle);
            let (listener, address) = listener();
            let ticket =
                engine.submit_accept_stream(listener.as_fd().into(), None).expect("accept stream");
            assert_eq!(ticket.id().cookie().kind(), Some(SyscallOpKind::AcceptMultishot));

            let remote = engine.remote();
            thread::scope(|scope| {
                scope.spawn(|| {
                    thread::sleep(Duration::from_millis(20));
                    remote.wake();
                });
                core::assert_matches!(engine.wait_event().expect("wait"), Activity::Remote);
            });

            let duration = Duration::from_millis(20);
            let _timer = engine.submit(SyscallOp::Timeout { duration }).expect("timer");
            core::assert_matches!(engine.wait_event().expect("wait"), Activity::Completion(_));

            let _client = TcpStream::connect(address).expect("connect");
            core::assert_matches!(engine.wait_event().expect("wait"), Activity::Stream);
            let event = engine.next_stream_event().expect("event");
            core::assert_matches!(event.item, StreamItem::Accept(_));
            drop(event);

            let _canceling = engine.cancel_stream(ticket);
            loop {
                core::assert_matches!(engine.wait_event().expect("wait"), Activity::Stream);
                if engine.next_stream_event().is_some_and(|event| event.is_terminal()) {
                    break;
                }
            }
            core::assert_matches!(engine.wait_event().expect("wait"), Activity::Idle);
        })
        .expect("engine");
    }
}

/// Nothing reaps during an offload scope, so its wait leaves a stream's events in the
/// kernel once the engine holds as many as it has slots. None is lost.
#[test]
fn an_offload_scope_does_not_collect_a_stream_without_bound() {
    use crate::offload::OffloadPlaces;

    const CLIENTS: usize = 64;
    for &(backends, emulated) in STREAM_CASES {
        let config = config(backends).with_quirks(Quirks::OFFLOAD_MAY_BLOCK);
        Engine::<Heap>::scope(&PCB, &config, |engine| {
            force_fallback(engine, SyscallOpKind::AcceptMultishot, emulated);
            let (listener, address) = listener();
            let ticket =
                engine.submit_accept_stream(listener.as_fd().into(), None).expect("accept stream");
            let connect = || {
                let one = |_| {
                    thread::sleep(Duration::from_millis(2));
                    TcpStream::connect(address).expect("connect")
                };
                (0..CLIENTS).map(one).collect::<Vec<_>>()
            };
            let clients = engine.scoped_offload(|scope| {
                let clients = scope.spawn(OffloadPlaces::LOCAL, connect).expect("spawn");
                scope.join(clients).expect("join")
            });
            let held = engine.stream_ready.len();
            assert!(held < CLIENTS, "{held} events held for 8 slots");
            for _ in &clients {
                let event = engine.wait_stream_event().expect("wait stream").expect("event");
                core::assert_matches!(event.item, StreamItem::Accept(_));
            }
            let _canceling = engine.cancel_stream(ticket);
            let end = engine.wait_stream_event().expect("wait cancel").expect("terminal event");
            assert!(end.is_terminal());
        })
        .expect("engine");
    }
}

#[test]
fn recv_stream_receives_chunks_wraps_and_handles_eof_or_cancel() {
    use std::io::Write as _;

    // Stream buffers must be configured for `submit_recv_stream`.
    each(&POLLERS, |engine| {
        let (left, _right) = tcp_pair();
        let err = engine
            .submit_recv_stream(left.as_fd().into())
            .expect_err("zero stream buffers rejected");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    });
    Engine::<Heap>::scope(&PCB, &config(POOL).with_stream_buffers(4), |engine| {
        let (left, _right) = tcp_pair();
        let err = engine.submit_recv_stream(left.as_fd().into()).expect_err("pool cannot recv");
        assert_eq!(err.kind(), ErrorKind::Unsupported);
    })
    .expect("engine");

    for &(backends, force_decline) in STREAM_CASES {
        let cfg = config(backends).with_stream_buffers(4).with_stream_buffer_size(64);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            force_fallback(engine, SyscallOpKind::RecvMultishot, force_decline);
            let (mut tx, rx) = tcp_pair();
            let rx_id = engine.register(adoptable(rx)).expect("register rx");
            let ticket = engine.submit_recv_stream(rx_id.into()).expect("recv stream");
            assert_eq!(ticket.kind(), StreamKind::Recv);

            // Send 10 distinct chunks through a 4-buffer ring/pool to verify wrap/recycle.
            let mut total = 0_usize;
            let mut chunks = 0_usize;
            for seq in 0_u8..10 {
                let payload = [b'a' + seq; 17];
                tx.write_all(&payload).expect("write");
                while total < usize::from(seq + 1) * payload.len() {
                    let ev = engine.wait_stream_event().expect("wait recv").expect("event");
                    assert_eq!(ev.id, ticket.id());
                    assert!(ev.more);
                    let StreamItem::Recv(sbuf) = ev.item else {
                        panic!("expected StreamItem::Recv, got {:?}", ev.item);
                    };
                    assert!(!sbuf.is_empty());
                    total += sbuf.len();
                    chunks += 1;
                }
            }
            assert_eq!(total, 170);
            assert!(chunks >= 10);

            // Closing the writer delivers EOF termination.
            drop(tx);
            loop {
                let ev = engine.wait_stream_event().expect("wait eof").expect("eof event");
                if ev.is_terminal() {
                    core::assert_matches!(ev.item, StreamItem::Ended);
                    assert_eq!(ev.terminal, Some(TerminalOutcome::Completed(0)));
                    break;
                }
            }
            drop(engine.unregister(rx_id).expect("unregister after eof"));

            // Also test cancelling an active recv stream.
            let (_tx2, rx2) = tcp_pair();
            let ticket2 = engine.submit_recv_stream(rx2.as_fd().into()).expect("recv stream 2");
            let _canceling = engine.cancel_stream(ticket2);
            let end2 = engine.wait_stream_event().expect("wait cancel").expect("end event");
            assert!(end2.is_terminal());
            core::assert_matches!(end2.item, StreamItem::Ended);
            core::assert_matches!(end2.terminal, Some(TerminalOutcome::Canceled(_)));
        })
        .expect("engine");
    }
}

#[test]
fn recv_stream_single_buffer_pool_rearms_after_drop() {
    use std::io::Write as _;

    // Force software `StreamBufPool` fallback with capacity 1 on EPOLL and URING.
    for backends in POLLERS {
        let cfg = config(backends).with_stream_buffers(1).with_stream_buffer_size(32);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            force_fallback(engine, SyscallOpKind::RecvMultishot, true);
            let (mut tx, rx) = tcp_pair();
            let _ticket = engine.submit_recv_stream(rx.as_fd().into()).expect("recv stream");

            tx.write_all(b"first").expect("write 1");
            {
                let ev1 = engine.wait_stream_event().expect("wait 1").expect("ev 1");
                assert!(ev1.more);
                let StreamItem::Recv(buf1) = ev1.item else {
                    panic!("expected Recv");
                };
                assert_eq!(buf1.as_slice(), b"first");
            }

            tx.write_all(b"second").expect("write 2");
            {
                let ev2 = engine.wait_stream_event().expect("wait 2").expect("ev 2");
                assert!(ev2.more);
                let StreamItem::Recv(buf2) = ev2.item else {
                    panic!("expected Recv");
                };
                assert_eq!(buf2.as_slice(), b"second");
            }
            drop(tx);
        })
        .expect("engine");
    }
}

/// Received bytes no caller collected go back to the stream pool at
/// teardown, so the pool's slab is freed rather than kept for good.
#[test]
fn teardown_returns_undelivered_stream_buffers_to_the_pool() {
    use std::io::Write as _;

    for backends in POLLERS {
        let cfg = config(backends).with_stream_buffers(4).with_stream_buffer_size(64);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            force_fallback(engine, SyscallOpKind::RecvMultishot, true);
            let (mut tx, rx) = tcp_pair();
            // A first item, collected, re-arms the receive...
            let _ticket = engine.submit_recv_stream(rx.as_fd().into()).expect("recv stream");
            tx.write_all(b"first").expect("write first");
            assert_eq!(next_recv(engine), (true, Some(b"first".to_vec()), None));
            // ...which completes with bytes nobody collects.
            tx.write_all(b"unread").expect("write unread");
            thread::sleep(Duration::from_millis(50));
            // Collect the completion into the stream queue (epoll reads
            // on readiness here), so the cancel in `drain` finds it done.
            assert!(engine.reap().is_none(), "no single-shot work");
            engine.drain().expect("drain");
            assert_eq!(engine.stream_pool_available(), Some(4), "every buffer returned");
        })
        .expect("engine");
    }
}

/// An empty datagram is an item, not the end: the stream delivers it
/// and the message after it, several times over (the native multishot,
/// which the kernel ends at zero bytes, is started again each time).
#[test]
fn recv_stream_delivers_empty_datagrams_and_goes_on() {
    use std::os::unix::net::UnixDatagram;

    for &(backends, force_decline) in STREAM_CASES {
        let cfg = config(backends).with_stream_buffers(4).with_stream_buffer_size(64);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            force_fallback(engine, SyscallOpKind::RecvMultishot, force_decline);
            let (tx, rx) = UnixDatagram::pair().expect("pair");
            let ticket = engine.submit_recv_stream(rx.as_fd().into()).expect("recv stream");
            for _ in 0..3 {
                tx.send(b"").expect("send empty");
                tx.send(b"next").expect("send next");
                assert_eq!(next_recv(engine), (true, Some(Vec::new()), None));
                assert_eq!(next_recv(engine), (true, Some(b"next".to_vec()), None));
            }
            let _canceling = engine.cancel_stream(ticket);
            let (more, item, terminal) = next_recv(engine);
            assert!(!more);
            assert_eq!(item, None);
            core::assert_matches!(terminal, Some(TerminalOutcome::Canceled(_)));
        })
        .expect("engine");
    }
}

/// A cancel racing an empty datagram ends the stream exactly once,
/// either cancelled or with the empty item as its last.
#[test]
fn recv_stream_cancel_racing_an_empty_datagram_ends_once() {
    use std::os::unix::net::UnixDatagram;

    for &(backends, force_decline) in STREAM_CASES {
        let cfg = config(backends).with_stream_buffers(4).with_stream_buffer_size(64);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            force_fallback(engine, SyscallOpKind::RecvMultishot, force_decline);
            let (tx, rx) = UnixDatagram::pair().expect("pair");
            let ticket = engine.submit_recv_stream(rx.as_fd().into()).expect("recv stream");
            tx.send(b"").expect("send empty");
            let _canceling = engine.cancel_stream(ticket);
            loop {
                let (more, item, terminal) = next_recv(engine);
                if more {
                    assert_eq!(item, Some(Vec::new()));
                    continue;
                }
                core::assert_matches!(
                    (item, terminal),
                    (None, Some(TerminalOutcome::Canceled(_)))
                        | (Some(_), Some(TerminalOutcome::Completed(0)))
                );
                break;
            }
            assert!(engine.wait_stream_event().expect("wait").is_none(), "ended once");
        })
        .expect("engine");
    }
}

/// Event ports read only pipes that cannot block.
#[cfg(any(kqueue, event_ports))]
fn pollable(pipe: impl AsFd) {
    if cfg!(event_ports) {
        rustix::fs::fcntl_setfl(pipe, rustix::fs::OFlags::NONBLOCK).expect("mode");
    }
}

#[cfg(any(kqueue, event_ports))]
#[test]
fn read_stream_pipe_delivers_chunks_eof_and_cancels() {
    use crate::stream::{StreamItem, StreamKind};

    let cfg = config(POLLER).with_stream_buffers(4).with_stream_buffer_size(64);
    Engine::<Heap>::scope(&PCB, &cfg, |engine| {
        assert!(engine.supports(SyscallOpKind::ReadMultishot));
        let (reader, mut writer) = std::io::pipe().expect("pipe");
        pollable(&reader);
        let ticket = engine.submit_read_stream(reader.as_fd().into()).expect("read stream");
        assert_eq!(ticket.kind(), StreamKind::Read);

        std::io::Write::write_all(&mut writer, b"alpha").expect("write 1");
        {
            let ev1 = engine.wait_stream_event().expect("wait 1").expect("ev 1");
            assert!(ev1.more);
            let StreamItem::Recv(buf1) = ev1.item else { panic!("expected chunk") };
            assert_eq!(buf1.as_slice(), b"alpha");
        }

        std::io::Write::write_all(&mut writer, b"beta").expect("write 2");
        {
            let ev2 = engine.wait_stream_event().expect("wait 2").expect("ev 2");
            assert!(ev2.more);
            let StreamItem::Recv(buf2) = ev2.item else { panic!("expected chunk") };
            assert_eq!(buf2.as_slice(), b"beta");
        }

        drop(writer);
        {
            let eof = engine.wait_stream_event().expect("wait eof").expect("eof");
            assert!(!eof.more);
            assert_eq!(eof.terminal, Some(TerminalOutcome::Completed(0)));
        }

        // Cancel a quiet pipe read stream cleanly.
        let (reader2, _writer2) = std::io::pipe().expect("pipe 2");
        pollable(&reader2);
        let ticket2 = engine.submit_read_stream(reader2.as_fd().into()).expect("read stream 2");
        let _canceling = engine.cancel_stream(ticket2);
        {
            let canceled = engine.wait_stream_event().expect("wait cancel").expect("cancel");
            assert!(!canceled.more);
            core::assert_matches!(canceled.terminal, Some(TerminalOutcome::Canceled(_)));
        }
    })
    .expect("engine");
}
