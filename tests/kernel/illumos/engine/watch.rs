//! `WatchVnode` on event ports (`PORT_SOURCE_FILE`).

use super::*;
use crate::op::VnodeEvents;
use std::fs::{File, Permissions};
use std::os::unix::fs::PermissionsExt as _;

/// Runs `test` on an engine whose watches may miss truncations.
fn watching(test: impl FnOnce(&mut Engine<'_, Heap>, &Scratch, &File)) {
    let config = config(EVENT_PORTS).with_quirks(Quirks::WATCH_MISSES_TRUNCATION);
    let scratch = Scratch::new("watch");
    let file = File::options()
        .create_new(true)
        .read(true)
        .write(true)
        .open(scratch.path.join("a"))
        .expect("file");
    Engine::scope(&PCB, &config, |engine| test(engine, &scratch, &file)).expect("engine");
}

fn watch<'e>(file: &impl AsFd, events: VnodeEvents) -> SyscallOp<'e, '_, Heap> {
    SyscallOp::WatchVnode { target: file.as_fd().into(), events }
}

const ALL_EVENTS: VnodeEvents = VnodeEvents::WRITE
    .union(VnodeEvents::ATTRIB)
    .union(VnodeEvents::DELETE)
    .union(VnodeEvents::RENAME)
    .union(VnodeEvents::REVOKE);

/// Asserts that no watch ends within a tenth of a second.
fn quiet(engine: &mut Engine<'_, Heap>) {
    let duration = Duration::from_millis(100);
    let timer = engine.submit(SyscallOp::Timeout { duration }).expect("timer");
    assert_eq!(only(engine).cookie, timer.cookie(), "no watch ended");
}

#[test]
fn a_watch_needs_the_opt_in() {
    each(&ALL, |engine| {
        assert!(!engine.supports(SyscallOpKind::WatchVnode));
        let file = File::open("/etc/passwd").expect("file");
        let rejected = engine.submit(watch(&file, VnodeEvents::WRITE)).expect_err("default");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
    });
}

/// Something done to the watched file at the path, and to another path.
type Change = fn(&File, &std::path::Path, &std::path::Path);

/// Each on a file of its own: `/proc` can lose the name of one that was linked
/// and then renamed.
#[test]
fn each_change_reports_its_event() {
    let changes: [(Change, VnodeEvents); 6] = [
        (|mut file, _, _| file.write_all(b"x").expect("write"), VnodeEvents::WRITE),
        (
            |file, _, _| file.set_permissions(Permissions::from_mode(0o600)).expect("chmod"),
            VnodeEvents::ATTRIB,
        ),
        (|_, name, other| std::fs::hard_link(name, other).expect("link"), VnodeEvents::ATTRIB),
        (|_, name, other| std::fs::rename(name, other).expect("rename"), VnodeEvents::RENAME),
        (
            |_, name, other| {
                std::fs::write(other, b"").expect("another file");
                std::fs::rename(other, name).expect("replace");
            },
            VnodeEvents::DELETE,
        ),
        (|_, name, _| std::fs::remove_file(name).expect("unlink"), VnodeEvents::DELETE),
    ];
    for (index, (change, expected)) in changes.into_iter().enumerate() {
        watching(|engine, scratch, file| {
            let ticket = engine.submit(watch(file, ALL_EVENTS)).expect("watch");
            change(file, &scratch.path.join("a"), &scratch.path.join("b"));
            let done = only(engine);
            assert_eq!(done.cookie, ticket.cookie());
            let Done::WatchVnode(Some(events)) = done.done else { panic!("change {index}") };
            assert_eq!(done.outcome, TerminalOutcome::Completed(events.bits()));
            assert!(events.contains(expected), "change {index}: {events:?}");
            if expected == VnodeEvents::DELETE {
                let nameless = engine.submit(watch(file, ALL_EVENTS)).expect_err("no name");
                assert_eq!(nameless.error.kind(), ErrorKind::InvalidInput);
            }
        });
    }
}

/// The gap the opt-in accepts, and a watch that is canceled and then never
/// completes its slot again.
#[test]
fn a_truncation_is_missed_and_a_canceled_watch_is_gone() {
    watching(|engine, _, file| {
        let ticket = engine.submit(watch(file, ALL_EVENTS)).expect("watch");
        file.set_len(100).expect("grow");
        file.set_len(1).expect("shrink");
        quiet(engine);
        let _canceling = engine.cancel(ticket);
        assert_eq!(only(engine).outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        (&*file).write_all(b"late").expect("write");
        quiet(engine);
        // Teardown ends this one.
        let _pending = engine.submit(watch(file, ALL_EVENTS)).expect("watch");
    });
}

#[test]
fn refusals_return_the_watch_intact() {
    watching(|engine, _, file| {
        let (socket, _peer) = UnixStream::pair().expect("pair");
        let (pipe, _writer) = std::io::pipe().expect("pipe");
        for (op, expected) in [
            (watch(file, VnodeEvents::LINK), ErrorKind::Unsupported),
            (watch(file, VnodeEvents::EXTEND | VnodeEvents::WRITE), ErrorKind::Unsupported),
            (watch(file, VnodeEvents::empty()), ErrorKind::InvalidInput),
            (watch(&socket, VnodeEvents::WRITE), ErrorKind::InvalidInput),
            (watch(&pipe, VnodeEvents::WRITE), ErrorKind::InvalidInput),
        ] {
            let rejected = engine.submit(op).expect_err("refused");
            assert_eq!(rejected.error.kind(), expected);
            core::assert_matches!(rejected.op, SyscallOp::WatchVnode { .. });
        }
        assert_eq!(engine.in_flight(), 0);
    });
}
