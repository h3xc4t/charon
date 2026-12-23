use super::*;

/// What admitting a repeater holds and claims on `stream`: occupied
/// slots, reserved slots, reserved graph records, repeater records,
/// the claim and the waiter.
fn repeat_holds(
    engine: &Engine<'_, Heap>,
    stream: StreamId,
) -> (usize, usize, usize, usize, Option<RepeaterKey>, Option<CompletionCookie>) {
    let state =
        engine
            .slots
            .get(stream.slot(), stream.generation())
            .and_then(|flight| {
                if let FlightPhase::Stream(state) = &flight.phase { Some(state) } else { None }
            })
            .expect("the stream is live");
    (
        engine.slots.len(),
        engine.slots.reserved(),
        engine.graphs.reserved(),
        engine.repeaters.as_ref().map_or(0, Slots::len),
        state.claim,
        state.waiter,
    )
}

#[test]
fn repeat_admission_refuses_in_phases_and_changes_nothing() {
    use core::num::NonZero;

    use crate::graph::RepeatGraph;
    use crate::resource::Sequential;

    for &(primary, fallback) in STREAM_CASES {
        let cfg = config(primary)
            .with_stream_buffers(4)
            .with_stream_buffer_size(32)
            .with_graphs(2)
            .with_repeaters(1);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            force_fallback(engine, SyscallOpKind::RecvMultishot, fallback);
            let (_tx, rx) = tcp_pair();
            let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
            let (_reader, writer) = std::io::pipe().expect("pipe");
            let pipe = engine.register_as::<Sequential>(OwnedFd::from(writer)).expect("pipe");
            let lanes = |n| NonZero::new(n).expect("nonzero");
            let repeat = |n| {
                RepeatGraph::build(&stream, lanes(n), |item, t| {
                    t.send_sequential(pipe, item, &[])?;
                    Ok::<_, Error>(())
                })
                .expect("template")
            };
            let id = stream.id();
            let before = repeat_holds(engine, id);
            macro_rules! refused {
                ($graph:expr) => {{
                    let graph = $graph;
                    let nodes = graph.len();
                    let rejected = engine.admit_repeat(graph).expect_err("refused");
                    assert_eq!(rejected.graph.len(), nodes, "handed back whole");
                    assert_eq!(repeat_holds(engine, id), before, "a refusal changes nothing");
                    rejected.error.kind()
                }};
            }
            // 1. More lanes than stream buffers could never all run.
            assert_eq!(refused!(repeat(5)), ErrorKind::InvalidInput);
            // 4. Three lanes need three graph records; two are configured.
            assert_eq!(refused!(repeat(3)), ErrorKind::Busy);

            let key = engine.admit_repeat(repeat(2)).expect("admitted");
            assert_eq!(
                repeat_holds(engine, stream.id()),
                (1, 4, 2, 1, Some(key), None),
                "two lanes of two nodes: four slots and two records held, the stream claimed"
            );
            let held = repeat_holds(engine, stream.id());
            // 3. The stream is claimed: refused before capacity is looked at.
            let again = engine.admit_repeat(repeat(1)).expect_err("claimed");
            assert_eq!(again.error.kind(), ErrorKind::Busy);
            assert_eq!(repeat_holds(engine, stream.id()), held);
            // The claim is found at the stream item, before a stale sink.
            let (_r3, w3) = std::io::pipe().expect("pipe");
            let gone = engine.register_as::<Sequential>(OwnedFd::from(w3)).expect("pipe");
            let stale_sink = RepeatGraph::build(&stream, lanes(1), |item, t| {
                t.send_sequential(gone, item, &[])?;
                Ok::<_, Error>(())
            })
            .expect("template");
            drop(engine.unregister(gone.id()).expect("unregister"));
            let claimed = engine.admit_repeat(stale_sink).expect_err("claimed first");
            assert_eq!(claimed.error.kind(), ErrorKind::Busy);
            assert_eq!(repeat_holds(engine, stream.id()), held);
            // A graph that waits on a claimed stream is handed back.
            let waiter = OpGraph::build(|g| {
                let data = g.recv_stream_item(&stream, &[])?;
                g.send_sequential(pipe, data, &[])?;
                Ok::<_, Error>(())
            })
            .expect("graph");
            let rejected = engine.submit_graph(waiter).expect_err("claimed");
            assert_eq!(rejected.error.kind(), ErrorKind::Busy);

            assert!(engine.retire_repeat(key));
            assert!(!engine.retire_repeat(key), "a retired key is stale");
            assert_eq!(repeat_holds(engine, stream.id()), before, "retiring gives all back");

            // 2. The template's own refusals: a stale descriptor, then a
            // stream being cancelled.
            let stale = repeat(1);
            drop(engine.unregister(pipe.id()).expect("unregister"));
            assert_eq!(refused!(stale), ErrorKind::BadDescriptor);
            let (_reader2, writer2) = std::io::pipe().expect("pipe");
            let pipe2 = engine.register_as::<Sequential>(OwnedFd::from(writer2)).expect("pipe");
            let canceled = RepeatGraph::build(&stream, lanes(1), |item, t| {
                t.send_sequential(pipe2, item, &[])?;
                Ok::<_, Error>(())
            })
            .expect("template");
            let _canceling = engine.cancel_stream(stream);
            assert_eq!(refused!(canceled), ErrorKind::InvalidInput);
        })
        .expect("engine");
    }
}

#[test]
fn a_claimed_stream_keeps_its_items_and_its_room() {
    use core::num::NonZero;
    use std::io::Write as _;

    use crate::graph::RepeatGraph;
    use crate::resource::Sequential;

    for &(primary, fallback) in STREAM_CASES {
        let cfg = config(primary).with_stream_buffers(4).with_stream_buffer_size(32);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            force_fallback(engine, SyscallOpKind::RecvMultishot, fallback);
            let (mut tx, rx) = tcp_pair();
            let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
            let (_reader, writer) = std::io::pipe().expect("pipe");
            let pipe = engine.register_as::<Sequential>(OwnedFd::from(writer)).expect("pipe");
            // A waiter behind a read has not started when the repeater
            // claims the stream; when it starts, it is refused.
            let (gate_reader, mut gate) = std::io::pipe().expect("pipe");
            let gate_reader =
                engine.register_as::<Sequential>(OwnedFd::from(gate_reader)).expect("reg");
            let late = OpGraph::build(|g| {
                let wait = read_op(gate_reader.id().into(), 1);
                let first = g.add(wait, &[]).map_err(|rejected| rejected.error)?;
                let data = g.recv_stream_item(&stream, &[first])?;
                g.send_sequential(pipe, data, &[])?;
                Ok::<_, Error>(())
            })
            .expect("graph");
            let late_tickets = engine.submit_graph(late).expect("submit");
            let graph = RepeatGraph::build(&stream, NonZero::new(2).expect("2"), |item, t| {
                t.send_sequential(pipe, item, &[])?;
                Ok::<_, Error>(())
            })
            .expect("template");
            let key = engine.admit_repeat(graph).expect("admitted");
            gate.write_all(b"!").expect("open the gate");
            let done = graph_done(engine, &late_tickets);
            let TerminalOutcome::Failed { error, .. } = done[1].outcome else {
                panic!("the waiter is refused: {:?}", outcomes_of(&done));
            };
            assert_eq!(error.kind(), ErrorKind::Busy);
            assert_eq!(done[2].outcome, SKIPPED);

            // Of eight slots, the stream holds one and two lanes of two
            // nodes hold four: three are left to everything else.
            assert_eq!((engine.slots.len(), engine.slots.reserved()), (1, 4));
            let long = || SyscallOp::Timeout { duration: Duration::from_secs(3600) };
            let pending: Vec<_> =
                (0..3).map(|_| engine.submit(long()).expect("an unreserved slot")).collect();
            assert_eq!(engine.submit(long()).expect_err("reserved").error.kind(), ErrorKind::Busy);
            let one = OpGraph::build(|g| {
                g.add(long(), &[])?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("one");
            let rejected = engine.submit_graph(one).expect_err("reserved");
            assert_eq!(rejected.error.kind(), ErrorKind::Busy);
            for ticket in pending {
                drop(engine.cancel(ticket));
            }
            for _ in 0..3 {
                assert_eq!(only(engine).outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
            }

            // The claimed stream's item waits for its repeater.
            tx.write_all(b"held").expect("send");
            for _ in 0..50 {
                assert!(engine.next_stream_event().is_none(), "a claimed item is not handed out");
                thread::sleep(Duration::from_millis(1));
            }
            assert!(engine.wait_stream_event().expect("wait").is_none(), "no unclaimed stream");
            assert!(engine.retire_repeat(key));
            let event = engine.wait_stream_event().expect("wait").expect("the item, once released");
            let StreamItem::Recv(buffer) = &event.item else {
                panic!("expected the received bytes");
            };
            assert_eq!(buffer.as_slice(), b"held");
            drop(event);

            // A repeater still admitted at teardown does not hold it up.
            let graph = RepeatGraph::build(&stream, NonZero::new(1).expect("1"), |item, t| {
                t.send_sequential(pipe, item, &[])?;
                Ok::<_, Error>(())
            })
            .expect("template");
            engine.admit_repeat(graph).expect("admitted");
            tx.write_all(b"left").expect("send");
        })
        .expect("engine");
    }
}

#[test]
fn no_repeaters_configured_refuses_every_repeater() {
    use core::num::NonZero;

    use crate::graph::RepeatGraph;

    let cfg =
        config(READINESS).with_stream_buffers(4).with_stream_buffer_size(32).with_repeaters(0);
    Engine::<Heap>::scope(&PCB, &cfg, |engine| {
        let (_tx, rx) = tcp_pair();
        let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
        let graph =
            RepeatGraph::build(&stream, NonZero::new(1).expect("1"), |_, _| Ok::<_, Error>(()))
                .expect("template");
        let rejected = engine.admit_repeat(graph).expect_err("disabled");
        assert_eq!(rejected.error.kind(), ErrorKind::Busy);
        assert!(engine.repeaters.is_none());
    })
    .expect("engine");
}

#[test]
fn received_buffer_survives_graph_progress_and_stream_cancellation() {
    use std::io::Write as _;

    for &(primary, fallback) in STREAM_CASES {
        let cfg = config(primary).with_stream_buffers(4).with_stream_buffer_size(32);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            force_fallback(engine, SyscallOpKind::RecvMultishot, fallback);
            let (mut tx, rx) = tcp_pair();
            let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("recv stream");
            tx.write_all(b"held").expect("send");
            let output = engine.wait_stream_output().expect("wait").expect("item");
            let PendingStreamItem::Recv(buffer) = output.item else {
                panic!("expected received buffer");
            };
            let _canceling = engine.cancel_stream(stream);
            let graph = OpGraph::build(|g| {
                g.add(SyscallOp::Timeout { duration: Duration::ZERO }, &[])?;
                Ok::<_, Rejected<'_, '_, Heap>>(())
            })
            .expect("build graph");
            let tickets = engine.submit_graph(graph).expect("submit graph");
            assert_eq!(outcomes_of(&graph_done(engine, &tickets)), [TerminalOutcome::Completed(0)]);
            let end = engine.wait_stream_event().expect("wait").expect("end");
            assert!(end.is_terminal());
            drop(end);
            let leased = engine.lease_received_buffer(buffer).expect("buffer still held");
            assert_eq!(leased.as_slice(), b"held");
        })
        .expect("engine");
    }
}

/// The next event of a running repeater.
fn next_repeat(engine: &mut Engine<'_, Heap>) -> RepeatEvent {
    engine.wait_repeat_event().expect("wait").expect("a repeater runs")
}

/// Whether an item of a repeater ended and its event waits.
fn item_waiting(engine: &Engine<'_, Heap>) -> bool {
    engine
        .repeaters
        .as_ref()
        .is_some_and(|table| table.iter().any(|(_, _, record)| !record.reports.is_empty()))
}

/// Whether an instance has a sink the order gate holds back.
fn sink_held(engine: &Engine<'_, Heap>) -> bool {
    engine.repeaters.as_ref().is_some_and(|table| {
        table.iter().any(|(_, _, record)| {
            record.instances.iter().any(|state| matches!(state, LaneState::Live(i) if i.held != 0))
        })
    })
}

/// Instances running.
fn live_instances(engine: &Engine<'_, Heap>) -> usize {
    engine.repeaters.as_ref().map_or(0, |table| {
        table.iter().fold(0, |sum, (_, _, record)| {
            let live = record.instances.iter().filter(|s| matches!(s, LaneState::Live(_))).count();
            sum.saturating_add(live)
        })
    })
}

/// Reaps (nothing is reported) until `ready` holds, or panics.
fn pump_until(engine: &mut Engine<'_, Heap>, ready: impl Fn(&Engine<'_, Heap>) -> bool) {
    for _ in 0..5000 {
        if ready(engine) {
            return;
        }
        assert!(engine.reap().is_none(), "an instance's completion was reported");
        thread::sleep(Duration::from_millis(1));
    }
    assert!(ready(engine), "the repeater did not get there");
}

/// The next received bytes of `stream` on the public stream API.
fn stream_bytes(engine: &mut Engine<'_, Heap>) -> Vec<u8> {
    let event = engine.wait_stream_event().expect("wait").expect("a stream event");
    // Anything else compares unequal to the bytes expected.
    if let StreamItem::Recv(buffer) = &event.item { buffer.as_slice().to_vec() } else { Vec::new() }
}

#[test]
fn a_repeater_sends_each_item_in_order_and_reports_it() {
    use core::num::NonZero;
    use std::io::{Read as _, Write as _};

    use crate::graph::{RepeatEnd, RepeatEvent, RepeatGraph};
    use crate::resource::Sequential;

    for &(primary, fallback) in STREAM_CASES {
        let cfg = config(primary).with_stream_buffers(4).with_stream_buffer_size(32);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            force_fallback(engine, SyscallOpKind::RecvMultishot, fallback);
            let (mut tx, rx) = tcp_pair();
            let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
            let (mut first_out, first) = std::io::pipe().expect("pipe");
            let (mut second_out, second) = std::io::pipe().expect("pipe");
            let first = engine.register_as::<Sequential>(OwnedFd::from(first)).expect("reg");
            let second = engine.register_as::<Sequential>(OwnedFd::from(second)).expect("reg");
            #[cfg(target_os = "linux")]
            let chains = engine.linked_chains();
            let graph = RepeatGraph::build(&stream, NonZero::new(2).expect("2"), |item, t| {
                let sent = t.send_sequential(first, item, &[])?;
                t.send_sequential(second, item, &[sent])?;
                Ok::<_, Error>(())
            })
            .expect("template");
            let ticket = engine.submit_repeat(graph).expect("admitted");
            // One lane's instance waits on the stream; the other lane's
            // share stays reserved: occupied and reserved make what
            // admission held.
            assert_eq!((engine.slots.len(), engine.slots.reserved()), (4, 3));
            assert_eq!((engine.graphs.len(), engine.graphs.reserved()), (1, 1));
            assert_eq!(engine.wait().expect("wait").map(|c| c.cookie), None, "idle");
            let mut seq_next = 0_u64;
            for chunk in [b"one".as_slice(), b"two", b"three"] {
                tx.write_all(chunk).expect("send");
                let mut got = 0_usize;
                while got < chunk.len() {
                    let RepeatEvent::Item { repeat, seq, outcome } = next_repeat(engine) else {
                        panic!("an item event");
                    };
                    assert_eq!((repeat, seq), (ticket.id(), seq_next), "receive order");
                    seq_next = seq_next.saturating_add(1);
                    let TerminalOutcome::Completed(len) = outcome else {
                        panic!("the item completed: {outcome:?}");
                    };
                    got = got.saturating_add(usize_from(len));
                }
            }
            for out in [&mut first_out, &mut second_out] {
                let mut sent = [0_u8; 11];
                out.read_exact(&mut sent).expect("read");
                assert_eq!(&sent, b"onetwothree", "each target in receive order");
            }
            drop(tx);
            let event = next_repeat(engine);
            assert_eq!(
                event,
                RepeatEvent::Ended {
                    repeat: ticket.id(),
                    end: RepeatEnd::Completed { items: seq_next },
                    error: None,
                }
            );
            assert_eq!(engine.next_repeat_event(), None, "nothing follows the end");
            #[cfg(target_os = "linux")]

            assert_eq!(engine.linked_chains(), chains, "no sink was linked in the kernel");
            assert_eq!(
                (engine.slots.reserved(), engine.graphs.reserved(), engine.graphs.len()),
                (0, 0, 0),
                "retiring gives everything back"
            );
            // The repeater took the stream's end.
            assert!(engine.wait_stream_event().expect("wait").is_none());
        })
        .expect("engine");
    }
}

#[test]
fn a_lane_frees_only_when_its_event_is_taken() {
    use core::num::NonZero;
    use std::io::{Read as _, Write as _};

    use crate::graph::{RepeatEnd, RepeatEvent, RepeatGraph};
    use crate::resource::Sequential;

    for &(primary, fallback) in STREAM_CASES {
        let cfg = config(primary).with_stream_buffers(4).with_stream_buffer_size(32);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            force_fallback(engine, SyscallOpKind::RecvMultishot, fallback);
            let (mut tx, rx) = tcp_pair();
            let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
            let (mut out, pipe) = std::io::pipe().expect("pipe");
            let pipe = engine.register_as::<Sequential>(OwnedFd::from(pipe)).expect("reg");
            let graph = RepeatGraph::build(&stream, NonZero::new(1).expect("1"), |item, t| {
                t.send_sequential(pipe, item, &[])?;
                Ok::<_, Error>(())
            })
            .expect("template");
            let ticket = engine.submit_repeat(graph).expect("admitted");
            tx.write_all(b"first").expect("send");
            pump_until(engine, item_waiting);
            tx.write_all(b"second").expect("send");
            for _ in 0..50 {
                assert!(engine.reap().is_none());
                thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(repeat_holds(engine, stream.id()).5, None, "no lane waits");
            let mut sent = [0_u8; 5];
            out.read_exact(&mut sent).expect("read");
            assert_eq!(&sent, b"first");
            let item = |seq, len| RepeatEvent::Item {
                repeat: ticket.id(),
                seq,
                outcome: TerminalOutcome::Completed(len),
            };
            assert_eq!(next_repeat(engine), item(0, 5));
            assert_eq!(next_repeat(engine), item(1, 6), "taking it freed the lane");
            let id = ticket.id();
            engine.cancel_repeat(ticket);
            let ended = RepeatEvent::Ended { repeat: id, end: RepeatEnd::Canceled, error: None };
            assert_eq!(next_repeat(engine), ended);
            // The stream stays armed, its items its ticket holder's again.
            tx.write_all(b"third").expect("send");
            assert_eq!(stream_bytes(engine), b"third");
        })
        .expect("engine");
    }
}

#[test]
fn a_failed_sink_stops_the_repeater_and_leaves_the_stream_armed() {
    use core::num::NonZero;
    use std::io::Write as _;

    use crate::graph::{RepeatEnd, RepeatEvent, RepeatGraph};
    use crate::resource::Sequential;

    for &(primary, fallback) in STREAM_CASES {
        let cfg = config(primary).with_stream_buffers(4).with_stream_buffer_size(32);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            force_fallback(engine, SyscallOpKind::RecvMultishot, fallback);
            let (mut tx, rx) = tcp_pair();
            let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
            let (reader, pipe) = std::io::pipe().expect("pipe");
            // FreeBSD can return EPIPE while registering EVFILT_WRITE, before
            // the repeater has armed the next lane.
            close_reader(reader, &pipe);
            let pipe = engine.register_as::<Sequential>(OwnedFd::from(pipe)).expect("reg");
            let graph = RepeatGraph::build(&stream, NonZero::new(2).expect("2"), |item, t| {
                t.send_sequential(pipe, item, &[])?;
                Ok::<_, Error>(())
            })
            .expect("template");
            let ticket = engine.submit_repeat(graph).expect("admitted");
            tx.write_all(b"lost").expect("send");
            let RepeatEvent::Item { seq: 0, outcome, .. } = next_repeat(engine) else {
                panic!("the first item");
            };
            let TerminalOutcome::Failed { error, .. } = outcome else {
                panic!("the item failed: {outcome:?}");
            };
            assert_eq!(error.kind(), ErrorKind::BrokenPipe);
            let ended =
                RepeatEvent::Ended { repeat: ticket.id(), end: RepeatEnd::Failed, error: None };
            assert_eq!(next_repeat(engine), ended);
            assert_eq!(engine.slots.reserved(), 0);
            tx.write_all(b"after").expect("send");
            assert_eq!(stream_bytes(engine), b"after", "the stream stays armed");
        })
        .expect("engine");
    }
}

#[test]
fn a_sink_unregistered_between_items_fails_the_repeater() {
    use core::num::NonZero;
    use std::io::Write as _;

    use crate::graph::{RepeatEnd, RepeatEvent, RepeatGraph};
    use crate::resource::Sequential;

    for &(primary, fallback) in STREAM_CASES {
        let cfg = config(primary).with_stream_buffers(4).with_stream_buffer_size(32);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            force_fallback(engine, SyscallOpKind::RecvMultishot, fallback);
            let (mut tx, rx) = tcp_pair();
            let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
            let (_out, pipe) = std::io::pipe().expect("pipe");
            let pipe = engine.register_as::<Sequential>(OwnedFd::from(pipe)).expect("reg");
            let graph = RepeatGraph::build(&stream, NonZero::new(1).expect("1"), |item, t| {
                t.send_sequential(pipe, item, &[])?;
                Ok::<_, Error>(())
            })
            .expect("template");
            let ticket = engine.submit_repeat(graph).expect("admitted");
            tx.write_all(b"a").expect("send");
            pump_until(engine, item_waiting);
            // Between items nothing holds the sink's registration.
            drop(engine.unregister(pipe).expect("unregistered"));
            let item = RepeatEvent::Item {
                repeat: ticket.id(),
                seq: 0,
                outcome: TerminalOutcome::Completed(1),
            };
            assert_eq!(next_repeat(engine), item);
            let ended =
                RepeatEvent::Ended { repeat: ticket.id(), end: RepeatEnd::Failed, error: None };
            assert_eq!(next_repeat(engine), ended, "the next instance could not arm");
            assert_eq!((engine.slots.reserved(), engine.graphs.reserved()), (0, 0));
        })
        .expect("engine");
    }
}

#[test]
fn teardown_ends_a_repeater_with_held_sinks() {
    use core::num::NonZero;
    use std::io::Write as _;

    use rustix::fs::{OFlags, fcntl_setfl};

    use crate::graph::RepeatGraph;
    use crate::resource::Sequential;

    for &(primary, fallback) in STREAM_CASES {
        for panics in [false, true] {
            let cfg = config(primary).with_stream_buffers(4).with_stream_buffer_size(32);
            let (_reader, writer) = std::io::pipe().expect("pipe");
            // A full pipe: the first item's sink waits, the second's
            // is held back behind it.
            fcntl_setfl(&writer, OFlags::NONBLOCK).expect("non-blocking");
            while rustix::io::write(&writer, &[0_u8; 4096]).is_ok() {}
            fcntl_setfl(&writer, OFlags::empty()).expect("blocking");
            let run = || {
                Engine::<Heap>::scope(&PCB, &cfg, |engine| {
                    force_fallback(engine, SyscallOpKind::RecvMultishot, fallback);
                    let (mut tx, rx) = tcp_pair();
                    let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
                    let pipe =
                        engine.register_as::<Sequential>(OwnedFd::from(writer)).expect("reg");
                    let graph =
                        RepeatGraph::build(&stream, NonZero::new(2).expect("2"), |item, t| {
                            t.send_sequential(pipe, item, &[])?;
                            Ok::<_, Error>(())
                        })
                        .expect("template");
                    let _ticket = engine.submit_repeat(graph).expect("admitted");
                    tx.write_all(b"a").expect("send");
                    pump_until(engine, |engine| live_instances(engine) == 2);
                    tx.write_all(b"b").expect("send");
                    pump_until(engine, sink_held);
                    assert!(!panics, "inside the scope with a held sink");
                })
            };
            if panics {
                let unwound = std::panic::catch_unwind(run);
                assert!(unwound.is_err(), "{primary:?}");
            } else {
                run().expect("teardown ends the repeater");
            }
        }
    }
}

#[test]
fn a_failed_stream_ends_the_repeater_with_its_error() {
    use core::num::NonZero;

    use crate::graph::{RepeatEnd, RepeatEvent, RepeatGraph};
    use crate::resource::Sequential;

    for &(primary, fallback) in STREAM_CASES {
        let cfg = config(primary).with_stream_buffers(4).with_stream_buffer_size(32);
        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            force_fallback(engine, SyscallOpKind::RecvMultishot, fallback);
            let (tx, rx) = tcp_pair();
            let stream = engine.submit_recv_stream(rx.as_fd().into()).expect("stream");
            let (_out, pipe) = std::io::pipe().expect("pipe");
            let pipe = engine.register_as::<Sequential>(OwnedFd::from(pipe)).expect("reg");
            let graph = RepeatGraph::build(&stream, NonZero::new(2).expect("2"), |item, t| {
                t.send_sequential(pipe, item, &[])?;
                Ok::<_, Error>(())
            })
            .expect("template");
            let ticket = engine.submit_repeat(graph).expect("admitted");
            // Closing with a zero linger resets the connection.
            rustix::net::sockopt::set_socket_linger(&tx, Some(Duration::ZERO)).expect("linger");
            drop(tx);
            let RepeatEvent::Ended { repeat, end, error } = next_repeat(engine) else {
                panic!("the end");
            };
            assert_eq!((repeat, end), (ticket.id(), RepeatEnd::Failed));
            assert_eq!(error.map(|error| error.kind()), Some(ErrorKind::ConnectionReset));
        })
        .expect("engine");
    }
}

#[test]
fn every_engine_reports_the_process_probe() {
    let probed = HardwareCaps::probe();
    each(&ALL, |engine| {
        assert_eq!(engine.hardware_caps(), probed);
        assert_eq!(engine.hardware_caps(), PCB.hardware_caps(), "kept by the block");
    });
}
