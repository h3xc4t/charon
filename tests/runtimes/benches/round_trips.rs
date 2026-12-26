//! One byte sent over loopback TCP and echoed, with everything on one thread
//! apart from an `EngineThread`. Prints the median of five runs in µs per
//! round trip.
//!
//! ```sh
//! cargo bench --bench round_trips -- [WAY] [CONNECTIONS] [BACKEND]
//! ```
//!
//! `WAY` is one of [`WAYS`], or `all`. `BACKEND` is `epoll` or `poll` instead
//! of the engine's first choice.

use std::net::{Ipv4Addr, SocketAddr, TcpListener as StdListener, TcpStream as StdStream};
use std::time::Instant;

use charon::backend::BackendMask;
use charon::buf::{Heap, IoBuf};
use charon::engine::{Config, Engine};
use charon::op::{Done, OwnedDescriptor, SyscallOp};
use charon::process::ProcessControlBlock;
use charon::resource::ResourceId;
use charon::state::{Completed, Unsubmitted};
use charon::task::net::TcpStream;
use charon::task::{EngineThread, Handle};

static PCB: ProcessControlBlock = ProcessControlBlock::new();

const WAYS: [&str; 7] =
    ["engine", "tokio", "async-io", "thread", "thread-async-io", "drive-tokio", "drive-async-io"];
const TRIPS: usize = 40_000;
const RUNS: usize = 5;
const CAPACITY: usize = 512;

fn pairs(count: usize) -> Vec<(StdStream, StdStream)> {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let listener = StdListener::bind(address).expect("listener");
    let address = listener.local_addr().expect("address");
    let pair = |_| {
        let client = StdStream::connect(address).expect("client");
        let (server, _) = listener.accept().expect("server");
        for end in [&client, &server] {
            end.set_nodelay(true).expect("option");
            end.set_nonblocking(true).expect("mode");
        }
        (client, server)
    };
    (0..count).map(pair).collect()
}

fn config(backend: Option<&str>) -> Config {
    let config = Config::default().with_capacity(CAPACITY as u32).with_registered_files(256);
    let Some(backend) = backend else { return config };
    let primary = match backend {
        "epoll" => BackendMask::LINUX_EPOLL,
        "poll" => BackendMask::POSIX_POLL,
        other => panic!("no backend {other}"),
    };
    config.with_backends(primary | BackendMask::INLINE | BackendMask::BLOCKING_POOL)
}

fn byte() -> IoBuf<Heap, Unsubmitted> {
    let mut buf = IoBuf::try_heap(1).expect("buffer");
    buf.put_slice(b"o");
    buf
}

type Ids<'e> = Vec<[ResourceId<'e>; 2]>;

/// Starts the receive of one end and notes its place by slot.
fn receive<'e>(
    engine: &mut Engine<'e, Heap>,
    ids: &Ids<'e>,
    places: &mut [[usize; 2]],
    [pair, end]: [usize; 2],
    buf: IoBuf<Heap, Unsubmitted>,
) {
    let ticket =
        engine.submit(SyscallOp::Recv { target: ids[pair][end].into(), buf }).expect("receive");
    places[ticket.cookie().slot_index()] = [pair, end];
}

/// The engine's own loop, without tasks. Each end answers what it receives.
fn bare(engine: &mut Engine<'_, Heap>, connections: usize, trips: usize) -> f64 {
    let mut ids = Ids::new();
    for (client, server) in pairs(connections) {
        ids.push([client, server].map(|end| {
            ResourceId::from(engine.register(OwnedDescriptor::from(end)).expect("registered"))
        }));
    }
    let mut places = [[0; 2]; CAPACITY];
    for pair in 0..connections {
        for end in 0..2 {
            let buf = IoBuf::try_heap(1).expect("buffer");
            receive(engine, &ids, &mut places, [pair, end], buf);
        }
    }
    let start = Instant::now();
    for [client, _] in &ids {
        let _ticket =
            engine.submit(SyscallOp::Send { target: (*client).into(), buf: byte() }).expect("send");
    }
    let mut left = trips;
    let mut spare = Vec::new();
    while left > 0 {
        let done = engine.wait().expect("wait").expect("receives run");
        match done.done {
            Done::Send(buf) => spare.push(buf),
            Done::Recv(buf) => {
                assert_eq!(buf.as_slice(), b"o");
                let place @ [pair, end] = places[done.cookie.slot_index()];
                left -= usize::from(end == 0);
                receive(engine, &ids, &mut places, place, buf.reset());
                let buf = spare.pop().map_or_else(byte, |buf: IoBuf<Heap, Completed>| {
                    let mut buf = buf.reset();
                    buf.put_slice(b"o");
                    buf
                });
                let _ticket = engine
                    .submit(SyscallOp::Send { target: ids[pair][end].into(), buf })
                    .expect("send");
            }
            other => panic!("{other:?}"),
        }
    }
    per_trip(start, trips)
}

fn per_trip(start: Instant, trips: usize) -> f64 {
    start.elapsed().as_secs_f64() * 1e6 / trips as f64
}

/// `trips` round trips of one connection of the engine behind `handle`.
async fn client(stream: TcpStream, trips: usize) {
    let mut buf = byte();
    for _ in 0..trips {
        let (_, sent) = stream.write(buf).await.expect("sent");
        let (count, received) = stream.read(sent.reset()).await.expect("received");
        assert_eq!(count, 1);
        buf = again(received);
    }
}

async fn server(stream: TcpStream, trips: usize) {
    let mut buf = IoBuf::try_heap(1).expect("buffer");
    for _ in 0..trips {
        let (_, received) = stream.read(buf).await.expect("received");
        buf = stream.write(again(received)).await.expect("sent").1.reset();
    }
}

/// The received byte, to be sent.
fn again(received: IoBuf<Heap, Completed>) -> IoBuf<Heap, Unsubmitted> {
    let mut buf = received.reset();
    buf.put_slice(b"o");
    buf
}

/// Which executor runs the tasks of a [`Handle`].
#[derive(Clone, Copy)]
enum Executor<'a> {
    Tokio,
    Local(&'a smol::LocalExecutor<'static>),
}

async fn on_handle(
    executor: Executor<'_>,
    handle: Handle,
    connections: usize,
    trips: usize,
) -> f64 {
    let mut ends = Vec::new();
    for (client, server) in pairs(connections) {
        ends.push((
            TcpStream::from_std(&handle, client).await.expect("client"),
            TcpStream::from_std(&handle, server).await.expect("server"),
        ));
    }
    let each = trips / connections;
    let start = Instant::now();
    match executor {
        Executor::Tokio => {
            let tasks: Vec<_> = ends
                .into_iter()
                .flat_map(|(one, other)| {
                    [tokio::spawn(client(one, each)), tokio::spawn(server(other, each))]
                })
                .collect();
            for task in tasks {
                task.await.expect("task");
            }
        }
        Executor::Local(executor) => {
            let tasks: Vec<_> = ends
                .into_iter()
                .flat_map(|(one, other)| {
                    [executor.spawn(client(one, each)), executor.spawn(server(other, each))]
                })
                .collect();
            for task in tasks {
                task.await;
            }
        }
    }
    per_trip(start, each * connections)
}

fn tokio_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime")
}

/// Tokio's own sockets.
async fn native_tokio(connections: usize, trips: usize) -> f64 {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    async fn answer(end: StdStream, trips: usize, first: bool) {
        let mut stream = tokio::net::TcpStream::from_std(end).expect("stream");
        let mut buf = *b"o";
        for _ in 0..trips {
            if first {
                stream.write_all(&buf).await.expect("sent");
            }
            stream.read_exact(&mut buf).await.expect("received");
            if !first {
                stream.write_all(&buf).await.expect("sent");
            }
        }
    }
    let ends = pairs(connections);
    let each = trips / connections;
    let start = Instant::now();
    let tasks: Vec<_> = ends
        .into_iter()
        .flat_map(|(one, other)| {
            [tokio::spawn(answer(one, each, true)), tokio::spawn(answer(other, each, false))]
        })
        .collect();
    for task in tasks {
        task.await.expect("task");
    }
    per_trip(start, each * connections)
}

/// The sockets of async-io.
async fn native_async_io(
    executor: &smol::LocalExecutor<'static>,
    connections: usize,
    trips: usize,
) -> f64 {
    use smol::io::{AsyncReadExt as _, AsyncWriteExt as _};

    async fn answer(end: StdStream, trips: usize, first: bool) {
        let mut stream = smol::Async::new(end).expect("stream");
        let mut buf = *b"o";
        for _ in 0..trips {
            if first {
                stream.write_all(&buf).await.expect("sent");
            }
            stream.read_exact(&mut buf).await.expect("received");
            if !first {
                stream.write_all(&buf).await.expect("sent");
            }
        }
    }
    let ends = pairs(connections);
    let each = trips / connections;
    let start = Instant::now();
    let tasks: Vec<_> = ends
        .into_iter()
        .flat_map(|(one, other)| {
            [executor.spawn(answer(one, each, true)), executor.spawn(answer(other, each, false))]
        })
        .collect();
    for task in tasks {
        task.await;
    }
    per_trip(start, each * connections)
}

#[cfg(unix)]
fn driven(way: &str, config: &Config, connections: usize) -> f64 {
    use charon::task::{drive_on_async_io, drive_on_tokio};

    Engine::scope(&PCB, config, |engine| {
        if way == "drive-tokio" {
            let on = async |handle| on_handle(Executor::Tokio, handle, connections, TRIPS).await;
            return tokio_runtime().block_on(drive_on_tokio(engine, on));
        }
        let local = smol::LocalExecutor::new();
        let on =
            async |handle| on_handle(Executor::Local(&local), handle, connections, TRIPS).await;
        smol::block_on(local.run(drive_on_async_io(engine, on)))
    })
    .expect("engine")
    .expect("driven")
}

#[cfg(windows)]
fn driven(_way: &str, _config: &Config, _connections: usize) -> f64 {
    f64::NAN
}

fn run(way: &str, backend: Option<&str>, connections: usize) -> f64 {
    let config = config(backend);
    let local = smol::LocalExecutor::new();
    match way {
        "engine" => {
            Engine::scope(&PCB, &config, |engine| bare(engine, connections, TRIPS)).expect("engine")
        }
        "tokio" => tokio_runtime().block_on(native_tokio(connections, TRIPS)),
        "async-io" => smol::block_on(local.run(native_async_io(&local, connections, TRIPS))),
        "thread" => {
            let engine = EngineThread::start(&PCB, &config).expect("engine");
            let runtime = tokio_runtime();
            runtime.block_on(on_handle(Executor::Tokio, engine.handle(), connections, TRIPS))
        }
        "thread-async-io" => {
            let engine = EngineThread::start(&PCB, &config).expect("engine");
            let executor = Executor::Local(&local);
            smol::block_on(local.run(on_handle(executor, engine.handle(), connections, TRIPS)))
        }
        "drive-tokio" | "drive-async-io" => driven(way, &config, connections),
        other => panic!("{other} is not one of {WAYS:?}"),
    }
}

fn main() {
    // Cargo adds `--bench`.
    let mut args = std::env::args().skip(1).filter(|arg| arg != "--bench");
    let way = args.next().unwrap_or_else(|| "all".into());
    let connections: usize = args.next().map_or(1, |count| count.parse().expect("a count"));
    let backend = args.next();
    for each in WAYS {
        if way != "all" && way != each {
            continue;
        }
        let mut runs: Vec<f64> =
            (0..RUNS).map(|_| run(each, backend.as_deref(), connections)).collect();
        runs.sort_by(f64::total_cmp);
        println!("{each:16} {connections:4} {:8.2}", runs[RUNS / 2]);
    }
}
