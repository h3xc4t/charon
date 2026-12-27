#![expect(clippy::expect_used, reason = "failed fixture setup panics")]

use core::future::poll_fn;
use core::net::{Ipv4Addr, SocketAddr};
use core::task::Poll;

use super::{Buffered, ByteSink, ByteSource};
use crate::engine::Config;
use crate::error::ErrorKind;
use crate::process::ProcessControlBlock;
use crate::task::test_support::local;
use crate::task::{EngineThread, Handle, net};

static PCB: ProcessControlBlock = ProcessControlBlock::new();

const LEN: usize = 300_000;

async fn pair(handle: &Handle) -> (net::TcpStream, net::TcpStream) {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let listener = net::TcpListener::bind(handle, address).await.expect("listener");
    let client = net::TcpStream::connect(handle, listener.local_addr()).await.expect("client");
    (client, listener.accept().await.expect("server"))
}

async fn put_all<T: ByteSink>(sink: &mut Buffered<T>, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        let count = poll_fn(|context| sink.poll_put(context, bytes)).await.expect("written");
        bytes = bytes.get(count..).expect("no more than there are");
    }
}

/// Reads to the end, and gives up some waits on the way.
async fn take_all<T: ByteSource>(source: &mut Buffered<T>) -> Vec<u8> {
    let mut found = Vec::new();
    loop {
        // The first poll of a read is thrown away, as a dropped future does.
        poll_fn(|context| Poll::Ready(source.poll_fill(context).is_ready())).await;
        poll_fn(|context| source.poll_fill(context)).await.expect("read");
        let count = source.buffer().len().min(77);
        if count == 0 {
            return found;
        }
        found.extend_from_slice(source.buffer().get(..count).expect("in the buffer"));
        source.take(count);
    }
}

#[test]
#[cfg_attr(
    all(target_os = "macos", not(darwin_msg_nosignal)),
    ignore = "sockets send from deployment target 11 on"
)]
fn bytes_cross_in_order_and_end() {
    let engine = EngineThread::start(&PCB, &Config::default()).expect("engine");
    let handle = engine.handle();
    let bytes: Vec<u8> = (0..LEN).map(|at| (at % 251).to_le_bytes()[0]).collect();
    let (client, server) = local(pair(&handle));
    let mut client = Buffered::new(client, 1000).expect("buffered");
    let mut server = Buffered::new(server, 4096).expect("buffered");
    let found = std::thread::scope(|scope| {
        scope.spawn(|| {
            local(async {
                put_all(&mut client, &bytes).await;
                poll_fn(|context| client.poll_end(context)).await.expect("closed");
                poll_fn(|context| client.poll_end(context)).await.expect("closed before");
            });
        });
        local(take_all(&mut server))
    });
    assert!(found == bytes);
}

#[test]
fn a_buffer_needs_room() {
    let refused = Buffered::new((), 0).expect_err("no room");
    assert_eq!(refused.kind(), ErrorKind::InvalidInput);
}
