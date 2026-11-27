use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, Ordering};

use super::Block;
use crate::op::{Signal, SignalSet};

/// An engine that lists its port and then takes a pending signal,
/// against a handler that delivers one: the engine takes it, or the
/// handler posts to its port, so the engine is woken to take it.
#[test]
fn a_wait_never_misses_a_signal() {
    loom::model(|| {
        let block = Arc::new(Block::new());
        block.block(SignalSet::of(Signal::Interrupt));
        let posted = Arc::new(AtomicBool::new(false));
        let handler = {
            let (block, posted) = (Arc::clone(&block), Arc::clone(&posted));
            loom::thread::spawn(move || {
                block.deliver(Signal::Interrupt, |_| posted.store(true, Ordering::SeqCst));
            })
        };
        block.listen(1).expect("listen");
        let took = block.take(SignalSet::of(Signal::Interrupt)).is_some();
        handler.join().expect("handler");
        assert!(took || posted.load(Ordering::SeqCst));
    });
}

/// Once `unlisten` returns, the handler does not post to the port: its
/// engine may close it.
#[test]
fn no_post_after_unlisten() {
    loom::model(|| {
        let block = Arc::new(Block::new());
        block.block(SignalSet::of(Signal::Quit));
        block.listen(1).expect("listen");
        let closed = Arc::new(AtomicBool::new(false));
        let handler = {
            let (block, closed) = (Arc::clone(&block), Arc::clone(&closed));
            loom::thread::spawn(move || {
                block.deliver(Signal::Quit, |_| assert!(!closed.load(Ordering::SeqCst)));
            })
        };
        block.unlisten(1);
        closed.store(true, Ordering::SeqCst);
        handler.join().expect("handler");
    });
}
