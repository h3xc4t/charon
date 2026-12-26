//! Each runtime spawns a task that waits for operations of an engine on another
//! thread, whose wakeups must end the wait of the runtime.

use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use charon::buf::IoBuf;
use charon::engine::Config;
use charon::op::{Done, SyscallOp, TerminalOutcome};
use charon::process::ProcessControlBlock;
use charon::task::{Descriptor, EngineThread, Handle};

static PCB: ProcessControlBlock = ProcessControlBlock::new();

fn start() -> EngineThread {
    EngineThread::start(&PCB, &Config::default()).expect("engine")
}

async fn pause(handle: &Handle, duration: Duration) {
    let ended = handle
        .submit([], move |engine, []| engine.submit(SyscallOp::Timeout { duration }))
        .expect("accepted")
        .await
        .expect("engine runs");
    assert_eq!(ended.outcome, TerminalOutcome::Completed(0));
}

async fn attach(handle: &Handle, socket: TcpStream) -> Descriptor {
    socket.set_nonblocking(true).expect("mode");
    handle.attach(socket).expect("accepted").await.expect("registered")
}

/// The runtime has nothing else to do while it waits, so only the engine thread
/// can wake it.
async fn ferry(handle: Handle) -> usize {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let client = TcpStream::connect(listener.local_addr().expect("address")).expect("client");
    let (server, _) = listener.accept().expect("server");
    let (client, server) = (attach(&handle, client).await, attach(&handle, server).await);
    let mut crossed = 0;
    for _ in 0..20 {
        let buf = IoBuf::try_heap_zeroed(9).expect("buffer");
        let reading = handle
            .submit([server.clone()], move |engine, [target]| {
                engine.submit(SyscallOp::Read { target, buf, offset: None })
            })
            .expect("accepted");
        pause(&handle, Duration::from_millis(1)).await;
        let mut buf = IoBuf::try_heap_zeroed(5).expect("buffer");
        buf.set_len(5);
        let writing = handle
            .submit([client.clone()], move |engine, [target]| {
                engine.submit(SyscallOp::Write { target, buf, offset: None })
            })
            .expect("accepted");
        assert_eq!(writing.await.expect("engine runs").outcome, TerminalOutcome::Completed(5));
        let Done::Read(read) = reading.await.expect("engine runs").done else {
            unreachable!("a read gives its buffer back");
        };
        crossed += read.len();
    }
    crossed
}

#[test]
fn tokio_runs_it_on_any_worker() {
    let engine = start();
    let runtime =
        tokio::runtime::Builder::new_multi_thread().worker_threads(2).build().expect("runtime");
    let tasks: Vec<_> = (0..8).map(|_| runtime.spawn(ferry(engine.handle()))).collect();
    for task in tasks {
        assert_eq!(runtime.block_on(task).expect("task"), 100);
    }
}

#[test]
fn tokio_runs_it_on_one_thread() {
    let engine = start();
    let runtime = tokio::runtime::Builder::new_current_thread().build().expect("runtime");
    let task = runtime.spawn(ferry(engine.handle()));
    assert_eq!(runtime.block_on(task).expect("task"), 100);
}

#[test]
fn smol_runs_it() {
    let engine = start();
    let task = smol::spawn(ferry(engine.handle()));
    assert_eq!(smol::block_on(task), 100);
}

#[test]
fn compio_runs_it() {
    let engine = start();
    let runtime = compio::runtime::Runtime::new().expect("runtime");
    let crossed = runtime
        .block_on(async { compio::runtime::spawn(ferry(engine.handle())).await.expect("task") });
    assert_eq!(crossed, 100);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn monoio_runs_it() {
    let engine = start();
    let mut runtime = monoio::RuntimeBuilder::<monoio::FusionDriver>::new()
        .enable_all()
        .build()
        .expect("runtime");
    let handle = engine.handle();
    assert_eq!(runtime.block_on(async { monoio::spawn(ferry(handle)).await }), 100);
}
