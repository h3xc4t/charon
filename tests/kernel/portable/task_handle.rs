#![expect(clippy::expect_used, reason = "failed fixture setup panics")]

use core::time::Duration;
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::channel;
use std::thread;

use super::{Descriptor, EngineThread, Finished, Handle, Submission};
use crate::buf::IoBuf;
use crate::engine::Config;
use crate::error::ErrorKind;
use crate::op::{CancelEffect, Done, SyscallOp, TerminalOutcome};
use crate::process::ProcessControlBlock;
use crate::task::test_support::local;

static PCB: ProcessControlBlock = ProcessControlBlock::new();

const HOUR: Duration = Duration::from_secs(3600);

fn start(capacity: u32) -> EngineThread {
    let config = Config { capacity, ..Config::default() }.with_registered_files(4);
    EngineThread::start(&PCB, &config).expect("engine")
}

fn sleep(handle: &Handle, duration: Duration) -> Submission {
    handle
        .submit([], move |engine, []| engine.submit(SyscallOp::Timeout { duration }))
        .expect("accepted")
}

fn read(handle: &Handle, from: &Descriptor, len: usize) -> Submission {
    let buf = IoBuf::try_heap_zeroed(len).expect("buffer");
    handle
        .submit([from.clone()], move |engine, [target]| {
            engine.submit(SyscallOp::Read { target, buf, offset: None })
        })
        .expect("accepted")
}

fn write(handle: &Handle, to: &Descriptor, bytes: &[u8]) -> Submission {
    let mut buf = IoBuf::try_heap_zeroed(bytes.len()).expect("buffer");
    buf.set_len(bytes.len());
    buf.as_mut_slice().copy_from_slice(bytes);
    handle
        .submit([to.clone()], move |engine, [target]| {
            engine.submit(SyscallOp::Write { target, buf, offset: None })
        })
        .expect("accepted")
}

fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let client = TcpStream::connect(listener.local_addr().expect("address")).expect("client");
    let (server, _) = listener.accept().expect("server");
    client.set_nonblocking(true).expect("mode");
    server.set_nonblocking(true).expect("mode");
    (client, server)
}

fn attach(handle: &Handle, socket: TcpStream) -> Descriptor {
    local(handle.attach(socket).expect("accepted")).expect("registered")
}

#[test]
fn everything_a_task_holds_can_be_sent() {
    fn sent<T: Send + 'static>() {}
    fn shared<T: Sync + Send + 'static>() {}
    shared::<Handle>();
    shared::<Descriptor>();
    shared::<EngineThread>();
    sent::<Submission>();
    sent::<super::Attaching>();
    sent::<Finished>();
}

fn sleep_often(handle: &Handle) {
    for _ in 0..100 {
        let ended = local(sleep(handle, Duration::ZERO)).expect("engine runs");
        assert_eq!(ended.outcome, TerminalOutcome::Completed(0));
    }
}

#[test]
fn a_result_frees_the_place_of_its_operation() {
    let engine = start(1);
    let handle = engine.handle();
    // `sleep` panics if the engine is full.
    sleep_often(&handle);
    for _ in 0..100 {
        let canceled = sleep(&handle, HOUR);
        canceled.cancel();
        let ended = local(canceled).expect("engine runs");
        assert_eq!(ended.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
    }
}

#[test]
fn threads_share_an_engine() {
    let engine = start(64);
    thread::scope(|scope| {
        for _ in 0..8 {
            let handle = engine.handle();
            scope.spawn(move || sleep_often(&handle));
        }
    });
}

#[test]
fn bytes_cross_and_the_last_clone_closes() {
    let engine = start(8);
    let handle = engine.handle();
    let (client, server) = pair();
    let (client, server) = (attach(&handle, client), attach(&handle, server));
    let reading = read(&handle, &server, 9);
    let written = local(write(&handle, &client, b"ferry")).expect("engine runs");
    assert_eq!(written.outcome, TerminalOutcome::Completed(5));
    core::assert_matches!(&written.done, Done::Write(buf) if buf.as_slice() == b"ferry");
    let found = local(reading).expect("engine runs");
    core::assert_matches!(&found.done, Done::Read(buf) if buf.as_slice() == b"ferry");

    drop(client);
    let end = local(read(&handle, &server, 9)).expect("engine runs");
    assert_eq!(end.outcome, TerminalOutcome::Completed(0));
}

#[test]
fn a_cancel_gives_the_buffer_back() {
    let engine = start(8);
    let handle = engine.handle();
    let (_client, server) = pair();
    let server = attach(&handle, server);
    // Some are canceled before their turn and some after.
    for turn in 0..200 {
        let reading = read(&handle, &server, 7);
        if turn % 2 == 0 {
            thread::yield_now();
        }
        reading.cancel();
        reading.cancel();
        let ended = local(reading).expect("engine runs");
        assert_eq!(ended.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        core::assert_matches!(&ended.done, Done::Read(buf) if buf.capacity() == 7);
    }
}

#[test]
fn a_dropped_future_frees_its_place() {
    let engine = start(1);
    let handle = engine.handle();
    let waiting = sleep(&handle, HOUR);
    let refused = handle
        .submit([], |engine, []| engine.submit(SyscallOp::Timeout { duration: HOUR }))
        .expect_err("full");
    assert_eq!(refused.error.kind(), ErrorKind::Busy);
    drop(waiting);
    let mut build = refused.build;
    let again = loop {
        match handle.submit([], build) {
            Ok(accepted) => break accepted,
            Err(refused) => build = refused.build,
        }
        thread::yield_now();
    };
    again.cancel();
    let ended = local(again).expect("engine runs");
    assert_eq!(ended.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
}

#[test]
fn descriptors_have_a_limit_and_an_engine() {
    let engine = start(8);
    let handle = engine.handle();
    // More often than there are places, also if nobody waits for them.
    for turn in 0..50 {
        let (client, _server) = pair();
        let attaching = loop {
            match handle.attach(client.try_clone().expect("duplicate")) {
                Ok(attaching) => break attaching,
                Err((error, _)) => assert_eq!(error.kind(), ErrorKind::LimitReached),
            }
            thread::yield_now();
        };
        if turn % 2 == 0 {
            local(attaching).map(drop).expect("registered");
        }
    }
    let other = start(8);
    let foreign = attach(&other.handle(), pair().0);
    let refused = handle
        .submit([foreign], |engine, [target]| {
            let buf = IoBuf::try_heap_zeroed(1).expect("buffer");
            engine.submit(SyscallOp::Read { target, buf, offset: None })
        })
        .expect_err("another engine");
    assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
}

#[test]
fn the_end_of_the_engine_ends_its_futures() {
    let engine = start(8);
    let handle = engine.handle();
    let server = attach(&handle, pair().1);
    let waiting = [sleep(&handle, HOUR), sleep(&handle, HOUR)];
    drop(engine);
    for future in waiting {
        let ended = local(future).expect("ended by the engine");
        assert_eq!(ended.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
    }
    let refused = handle
        .submit([], |engine, []| engine.submit(SyscallOp::Timeout { duration: HOUR }))
        .expect_err("closed");
    assert_eq!(refused.error.kind(), ErrorKind::Canceled);
    let (error, _socket) = handle.attach(pair().0).expect_err("closed");
    assert_eq!(error.kind(), ErrorKind::Canceled);
    drop(server);
}

#[test]
fn a_panic_ends_every_future() {
    let engine = start(8);
    let handle = engine.handle();
    let waiting = sleep(&handle, HOUR);
    let broken = handle.submit([], |_, []| panic!("a closure of this test")).expect("accepted");
    assert_eq!(local(waiting).expect_err("no engine").kind(), ErrorKind::Canceled);
    assert_eq!(local(broken).expect_err("no engine").kind(), ErrorKind::Canceled);
}

#[test]
fn the_engine_thread_may_drop_its_owner() {
    let engine = start(8);
    let handle = engine.handle();
    let (send, receive) = channel();
    let last = handle
        .submit([], move |submitter, []| {
            drop::<EngineThread>(receive.recv().expect("owner"));
            submitter.submit(SyscallOp::Timeout { duration: HOUR })
        })
        .expect("accepted");
    send.send(engine).expect("closure waits");
    let ended = local(last).expect("ended by the engine");
    assert_eq!(ended.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
}
