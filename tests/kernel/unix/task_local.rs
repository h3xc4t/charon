#![expect(clippy::expect_used, reason = "failed fixture setup panics")]

use core::net::{Ipv4Addr, SocketAddr};
use core::pin::Pin;
use core::task::Poll;
use core::time::Duration;
use std::fs::OpenOptions;
use std::thread;
use std::time::Instant;

use super::shared_tests::{ALL, PCB, config, each as each_backend};
use super::{BackendMask, Engine, ErrorKind};
use crate::buf::{Heap, IoBuf};
use crate::error::Error;
#[cfg(any(target_os = "linux", kqueue))]
use crate::process::{ChildHandle, ExitStatus};
use crate::task::fs::File;
use crate::task::net::{TcpListener, TcpStream, UnixStream};
#[cfg(any(target_os = "linux", kqueue))]
use crate::task::process::Child;
use crate::task::test_support::local;
use crate::task::{Handle, drive_on_async_io, drive_on_tokio};

const HOUR: Duration = Duration::from_secs(3600);

fn runtime() -> ::tokio::runtime::Runtime {
    ::tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime")
}

/// Runs `main` on both reactors and each backend with a descriptor.
fn each<F, T>(main: impl Fn(Handle) -> F, check: impl Fn(T))
where
    F: Future<Output = T>,
{
    let runtime = runtime();
    let drivable = |engine: &Engine<'_, Heap>| {
        engine.active_backends().intersects(
            BackendMask::LINUX_IO_URING
                .union(BackendMask::LINUX_EPOLL)
                .union(BackendMask::DARWIN_KQUEUE)
                .union(BackendMask::BSD_KQUEUE)
                .union(BackendMask::SOLARIS_EVENT_PORTS),
        )
    };
    let judge = |drivable: bool, ended: Result<T, Error>| {
        if drivable {
            check(ended.expect("driven"));
        } else {
            assert_eq!(ended.err().expect("refused").kind(), ErrorKind::Unsupported);
        }
    };
    each_backend(&ALL, |engine| {
        let ended = runtime.block_on(async {
            // A lost wakeup fails the test and does not hang it.
            let driven = drive_on_tokio(engine, &main);
            ::tokio::time::timeout(Duration::from_secs(20), driven).await.expect("in time")
        });
        judge(drivable(engine), ended);
    });
    each_backend(&ALL, |engine| {
        let ended = ::async_io::block_on(within(drive_on_async_io(engine, &main)));
        judge(drivable(engine), ended);
    });
}

/// `future`, or a failure after a while, on async-io.
async fn within<F: Future>(future: F) -> F::Output {
    let mut future = core::pin::pin!(future);
    let mut limit = ::async_io::Timer::after(Duration::from_secs(20));
    core::future::poll_fn(|context| {
        if let Poll::Ready(output) = future.as_mut().poll(context) {
            return Poll::Ready(output);
        }
        assert!(Pin::new(&mut limit).poll(context).is_pending(), "in time");
        Poll::Pending
    })
    .await
}

async fn pair(handle: &Handle) -> (TcpStream, TcpStream) {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let listener = TcpListener::bind(handle, address).await.expect("listener");
    let client = TcpStream::connect(handle, listener.local_addr()).await.expect("client");
    (client, listener.accept().await.expect("server"))
}

async fn cross(handle: Handle) -> usize {
    let (client, server) = pair(&handle).await;
    let mut buf = IoBuf::try_heap(8).expect("buffer");
    for turn in 0..200 {
        buf.clear();
        buf.put_slice(b"ferry");
        if turn % 50 == 0 {
            // Nothing but the timer ends this wait.
            handle.sleep(Duration::from_millis(2)).await.expect("slept");
        }
        let sent = client.write_all(buf).await.expect("sent");
        let (count, received) = server.read(sent.reset()).await.expect("received");
        assert_eq!((count, received.as_slice()), (5, &b"ferry"[..]));
        // With an answer, no write waits for a delayed acknowledgment.
        let answered = server.write_all(received.reset()).await.expect("answered");
        let (count, answer) = client.read(answered.reset()).await.expect("answer");
        assert_eq!((count, answer.as_slice()), (5, &b"ferry"[..]));
        buf = answer.reset();
    }
    200
}

#[test]
#[cfg_attr(
    all(target_os = "macos", not(darwin_msg_nosignal)),
    ignore = "sockets send from deployment target 11 on"
)]
fn operations_end_without_another_thread() {
    each(cross, |turns| assert_eq!(turns, 200));
}

/// The backend that waits does not run these itself, so what wakes the task is
/// the thread or the driver that does.
#[test]
fn a_result_of_another_backend_wakes_the_task() {
    let store = async |handle: Handle| {
        let name = format!("charon-task-local-{}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let std = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&path);
        std::fs::remove_file(&path).expect("unlinked");
        let file = File::from_std(&handle, std.expect("file")).await.expect("registered");
        let mut buf = IoBuf::try_heap(5).expect("buffer");
        for _ in 0..100 {
            buf.clear();
            buf.put_slice(b"ferry");
            let written = file.write_all_at(buf, 0).await.expect("written");
            file.sync_data().await.expect("stored");
            let (count, read) = file.read_at(written.reset(), 0).await.expect("read");
            assert_eq!((count, read.as_slice()), (5, &b"ferry"[..]));
            buf = read.reset();
        }
    };
    each(store, |()| {});
}

#[cfg(any(target_os = "linux", kqueue))]
#[test]
fn the_end_of_a_child_wakes_the_task() {
    let wait = async |handle: Handle| {
        let mut command = std::process::Command::new("/bin/sh");
        command.args(["-c", "sleep 0.05; exit 7"]);
        let child = ChildHandle::from_child(command.spawn().expect("child")).expect("handle");
        Child::from_handle(&handle, child).wait().await.expect("ended")
    };
    each(wait, |status| assert_eq!(status, ExitStatus::Exited(7)));
}

/// The backends take 64 events at a time from the kernel, and Tokio reports
/// only changes. The rest must not wait for the next change.
#[test]
fn more_events_than_a_batch_wake_the_task() {
    use std::io::Write as _;
    let burst = async |handle: Handle| {
        let mut waiting = Vec::new();
        for _ in 0..100 {
            let (ours, peer) = std::os::unix::net::UnixStream::pair().expect("pair");
            let ours = UnixStream::from_std(&handle, ours).await.expect("registered");
            waiting.push((ours.read(IoBuf::try_heap(1).expect("buffer")), peer));
        }
        // The engine has the receives before the bytes come.
        handle.sleep(Duration::from_millis(5)).await.expect("slept");
        for (_, peer) in &mut waiting {
            peer.write_all(b"x").expect("sent");
        }
        for (read, _peer) in waiting {
            assert_eq!(read.await.expect("received").0, 1);
        }
    };
    for backends in ALL {
        let config = config(backends).with_capacity(128);
        Engine::scope(&PCB, &config, |engine| {
            let driven = async {
                let driven = drive_on_tokio(engine, &burst);
                ::tokio::time::timeout(Duration::from_secs(20), driven).await
            };
            let ended = runtime().block_on(driven).expect("no event left in the kernel");
            // Not every backend has a descriptor.
            ended.err().filter(|error| error.kind() != ErrorKind::Unsupported)
        })
        .expect("engine")
        .map_or(Ok(()), Err)
        .expect("driven");
    }
}

#[test]
fn a_timer_is_not_late() {
    let sleep = async |handle: Handle| {
        let begun = Instant::now();
        let _long = handle.sleep(HOUR);
        handle.sleep(Duration::from_millis(20)).await.expect("slept");
        begun.elapsed()
    };
    each(sleep, |slept| {
        assert!(slept >= Duration::from_millis(20));
        assert!(slept < Duration::from_secs(10), "{slept:?}");
    });
}

#[test]
#[cfg_attr(
    all(target_os = "macos", not(darwin_msg_nosignal)),
    ignore = "sockets send from deployment target 11 on"
)]
#[expect(clippy::disallowed_methods, reason = "the thread needs a `Handle` of its own")]
fn a_request_from_another_thread_wakes_the_task() {
    let ask = async |handle: Handle| {
        let (client, server) = pair(&handle).await;
        let asking = thread::spawn(move || {
            // The task waits by now.
            thread::sleep(Duration::from_millis(20));
            let mut buf = IoBuf::try_heap(1).expect("buffer");
            buf.put_slice(b"x");
            local(client.write_all(buf)).map(drop).expect("sent");
        });
        let buf = IoBuf::try_heap(1).expect("buffer");
        assert_eq!(server.read(buf).await.expect("received").0, 1);
        asking.join().expect("thread");
    };
    each(ask, |()| {});
}

#[test]
fn what_runs_is_canceled_when_main_ends() {
    each(
        async |handle| (handle.sleep(HOUR), handle),
        |(sleep, handle)| {
            let ended = local(sleep).expect_err("canceled");
            assert_eq!(ended.error.kind(), ErrorKind::Canceled);
            let refused = local(handle.sleep(HOUR)).expect_err("over");
            assert_eq!(refused.error.kind(), ErrorKind::Canceled);
        },
    );
}

#[test]
#[cfg_attr(
    all(target_os = "macos", not(darwin_msg_nosignal)),
    ignore = "sockets send from deployment target 11 on"
)]
fn a_dropped_engine_task_ends_its_futures() {
    let runtime = runtime();
    each_backend(&ALL[..1], |engine| {
        let (send, receive) = std::sync::mpsc::channel();
        runtime.block_on(async {
            let main = async |handle: Handle| {
                send.send(handle.sleep(HOUR)).expect("sent");
                core::future::pending::<()>().await;
            };
            let driven = drive_on_tokio(engine, main);
            ::tokio::time::timeout(Duration::from_millis(20), driven).await.expect_err("pending");
        });
        let sleep = receive.recv().expect("a timer");
        let ended = local(sleep).expect_err("no engine");
        assert_eq!(ended.error.kind(), ErrorKind::Canceled);
        // The timer that is left in the engine does not hold up the next one.
        runtime.block_on(async {
            let driven = drive_on_tokio(engine, cross);
            let turns = ::tokio::time::timeout(Duration::from_secs(20), driven).await;
            assert_eq!(turns.expect("in time").expect("driven"), 200);
        });
    });
}
