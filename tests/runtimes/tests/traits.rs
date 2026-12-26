//! The types of `charon::task` in the hands of code that knows only the traits
//! of `futures-io`, `futures-core` and Tokio, or no trait at all.

use std::net::{Ipv4Addr, SocketAddr};

use charon::buf::IoBuf;
use charon::engine::Config;
use charon::process::ProcessControlBlock;
use charon::task::io::Buffered;
use charon::task::net::{TcpListener, TcpStream};
use charon::task::{EngineThread, Handle};

static PCB: ProcessControlBlock = ProcessControlBlock::new();

const CLIENTS: usize = 8;
const LEN: usize = 200_000;

fn start() -> EngineThread {
    EngineThread::start(&PCB, &Config::default()).expect("engine")
}

fn bytes() -> Vec<u8> {
    (0..LEN).map(|at| (at % 251).to_le_bytes()[0]).collect()
}

async fn listen(handle: &Handle) -> TcpListener {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    TcpListener::bind(handle, address).await.expect("listener")
}

fn buffered(stream: TcpStream) -> Buffered<TcpStream> {
    Buffered::new(stream, 4096).expect("buffered")
}

/// Clients and a server, a task each.
async fn copy_on_tokio(handle: Handle) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, copy, split};

    async fn serve(listener: TcpListener) {
        let mut incoming = listener.incoming();
        for _ in 0..CLIENTS {
            let stream = incoming.next().await.expect("open").expect("accepted");
            tokio::spawn(async move {
                let (mut reader, mut writer) = split(buffered(stream));
                copy(&mut reader, &mut writer).await.expect("echoed");
                writer.shutdown().await.expect("shut down");
            });
        }
    }

    async fn call(handle: Handle, address: SocketAddr) {
        let stream = TcpStream::connect(&handle, address).await.expect("client");
        let (mut reader, mut writer) = split(buffered(stream));
        let sending = tokio::spawn(async move {
            writer.write_all(&bytes()).await.expect("sent");
            writer.shutdown().await.expect("shut down");
        });
        let mut found = Vec::new();
        reader.read_to_end(&mut found).await.expect("received");
        sending.await.expect("task");
        assert!(found == bytes());
    }

    let listener = listen(&handle).await;
    let address = listener.local_addr();
    let server = tokio::spawn(serve(listener));
    let clients: Vec<_> =
        (0..CLIENTS).map(|_| tokio::spawn(call(handle.clone(), address))).collect();
    for client in clients {
        client.await.expect("client");
    }
    server.await.expect("server");
}

#[test]
fn tokio_copies_both_ways() {
    let engine = start();
    let runtime =
        tokio::runtime::Builder::new_multi_thread().worker_threads(2).build().expect("runtime");
    runtime.block_on(copy_on_tokio(engine.handle()));
}

#[cfg(unix)]
#[test]
fn tokio_runs_the_engine_in_a_task() {
    use charon::engine::Engine;
    use charon::task::drive_on_tokio;

    let one = tokio::runtime::Builder::new_current_thread().enable_all().build();
    let several =
        tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build();
    for runtime in [one, several] {
        let runtime = runtime.expect("runtime");
        Engine::scope(&PCB, &Config::default(), |engine| {
            runtime.block_on(drive_on_tokio(engine, copy_on_tokio)).expect("driven");
        })
        .expect("engine");
    }
}

/// Tasks of a local executor, on the thread that also runs the engine.
#[cfg(unix)]
#[test]
fn smol_runs_the_engine_in_a_task() {
    use charon::engine::Engine;
    use charon::task::drive_on_async_io;

    let executor = smol::LocalExecutor::new();
    Engine::scope(&PCB, &Config::default(), |engine| {
        let driven = drive_on_async_io(engine, async |handle| {
            let tasks: Vec<_> =
                (0..CLIENTS).map(|_| executor.spawn(echo(handle.clone()))).collect();
            for task in tasks {
                task.await;
            }
        });
        smol::block_on(executor.run(driven)).expect("driven");
    })
    .expect("engine");
}

#[test]
fn smol_uses_the_traits_of_futures() {
    use smol::io::{AsyncReadExt as _, AsyncWriteExt as _, copy, split};
    use smol::stream::StreamExt;

    let engine = start();
    let handle = engine.handle();
    smol::block_on(async {
        let listener = listen(&handle).await;
        let address = listener.local_addr();
        let server = smol::spawn(async move {
            // Through the trait, and not the method of the same name.
            let mut incoming = listener.incoming();
            let stream = StreamExt::next(&mut incoming).await.expect("open").expect("accepted");
            let (reader, mut writer) = split(buffered(stream));
            copy(reader, &mut writer).await.expect("echoed");
            writer.close().await.expect("closed");
        });
        let stream = TcpStream::connect(&handle, address).await.expect("client");
        let (mut reader, mut writer) = split(buffered(stream));
        let sending = smol::spawn(async move {
            writer.write_all(&bytes()).await.expect("sent");
            writer.close().await.expect("closed");
        });
        let mut found = Vec::new();
        reader.read_to_end(&mut found).await.expect("received");
        sending.await;
        server.await;
        assert!(found == bytes());
    });
}

/// Without a trait: the buffers go to the engine and come back.
async fn echo(handle: Handle) {
    let listener = listen(&handle).await;
    let client = TcpStream::connect(&handle, listener.local_addr()).await.expect("client");
    let server = listener.accept().await.expect("server");
    let mut buf = IoBuf::try_heap(9).expect("buffer");
    buf.put_slice(b"ferry");
    let sent = client.write_all(buf).await.expect("sent");
    let received = server.read(sent.reset()).await.expect("received").1;
    server.write_all(received.reset()).await.expect("echoed");
    let mut chunks = client.received(9);
    let chunk = chunks.next().await.expect("open").expect("received");
    assert_eq!(chunk.as_slice(), b"ferry");
}

#[test]
fn compio_owns_the_buffers() {
    let engine = start();
    let runtime = compio::runtime::Runtime::new().expect("runtime");
    runtime.block_on(async {
        compio::runtime::spawn(echo(engine.handle())).await.expect("task");
    });
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn monoio_owns_the_buffers() {
    let engine = start();
    let mut runtime = monoio::RuntimeBuilder::<monoio::FusionDriver>::new()
        .enable_all()
        .build()
        .expect("runtime");
    let handle = engine.handle();
    runtime.block_on(async { monoio::spawn(echo(handle)).await });
}
