//! `WatchVnode` on kqueue (`EVFILT_VNODE`), on the file system `TMPDIR`
//! names.

use super::*;

use crate::op::VnodeEvents;
use std::fs::File;
use std::os::unix::fs::PermissionsExt as _;

const fn watch<'e, 'fd>(
    target: TargetDescriptor<'e, 'fd>,
    events: VnodeEvents,
) -> SyscallOp<'e, 'fd, Heap> {
    SyscallOp::WatchVnode { target, events }
}

/// The events a completed watch reports, checked against its count.
fn seen(done: &Completion<Heap>) -> VnodeEvents {
    let events = if let Done::WatchVnode(events) = done.done { events } else { None };
    let events = events.expect("a delivered watch");
    assert_eq!(done.outcome, TerminalOutcome::Completed(events.bits()));
    events
}

/// A file in `scratch`, open for reading and writing.
fn file_in(scratch: &Scratch) -> File {
    File::options()
        .create_new(true)
        .read(true)
        .write(true)
        .open(scratch.path.join("a"))
        .expect("file")
}

fn chmod(file: &File, mode: u32) {
    file.set_permissions(std::fs::Permissions::from_mode(mode)).expect("chmod");
}

/// Waits `ms` with a timer, which must end first: no watch delivered.
fn quiet(engine: &mut Engine<'_, Heap>, ms: u64) {
    let timer =
        engine.submit(SyscallOp::Timeout { duration: Duration::from_millis(ms) }).expect("timer");
    assert_eq!(only(engine).cookie, timer.cookie(), "no watch ended");
}

/// A truncation in either direction: an attribute change, except on
/// DragonFly's HAMMER2, which reports a write (and `EXTEND` on growth).
const TRUNCATE: VnodeEvents =
    if cfg!(target_os = "dragonfly") { VnodeEvents::WRITE } else { VnodeEvents::ATTRIB };

/// Removing one of two names: a delete, though the file keeps a name.
/// DragonFly's HAMMER2 reports nothing.
const UNLINK_ONE: Option<VnodeEvents> =
    if cfg!(target_os = "dragonfly") { None } else { Some(VnodeEvents::DELETE) };

/// A pipe has no vnode: `EINVAL`, but `EOPNOTSUPP` on DragonFly.
const NO_VNODE: ErrorKind =
    if cfg!(target_os = "dragonfly") { ErrorKind::Unsupported } else { ErrorKind::InvalidInput };

/// Each change ends the watch with the expected events, or, where the
/// kernel reports nothing, leaves it armed until canceled. The filesystem
/// can add flags, such as APFS reporting LINK when a name is removed.
#[test]
fn each_change_reports_its_event() {
    use std::io::Write as _;
    each(&[KQUEUE], |engine| {
        let scratch = Scratch::new("vnode");
        let file = file_in(&scratch);
        let (a, b, c) = (scratch.path.join("a"), scratch.path.join("b"), scratch.path.join("c"));
        let changes: [(&dyn Fn(), Option<VnodeEvents>); 7] = [
            (
                &|| (&file).write_all(b"x").expect("append"),
                Some(VnodeEvents::WRITE | VnodeEvents::EXTEND),
            ),
            (
                &|| std::os::unix::fs::FileExt::write_all_at(&file, b"y", 0).expect("overwrite"),
                Some(VnodeEvents::WRITE),
            ),
            (&|| file.set_len(100).expect("grow"), Some(TRUNCATE)),
            (&|| chmod(&file, 0o600), Some(VnodeEvents::ATTRIB)),
            (&|| std::fs::hard_link(&a, &c).expect("link"), Some(VnodeEvents::LINK)),
            (&|| std::fs::remove_file(&c).expect("unlink"), UNLINK_ONE),
            (&|| std::fs::rename(&a, &b).expect("rename"), Some(VnodeEvents::RENAME)),
        ];
        for (change, expected) in changes {
            let ticket =
                engine.submit(watch(file.as_fd().into(), VnodeEvents::all())).expect("watch");
            change();
            let Some(expected) = expected else {
                quiet(engine, 100);
                let _canceling = engine.cancel(ticket);
                assert_eq!(only(engine).outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
                continue;
            };
            let done = only(engine);
            assert_eq!(done.cookie, ticket.cookie());
            let events = seen(&done);
            assert!(events.contains(expected), "expected {expected:?}, saw {events:?}");
        }
        let _ticket = engine.submit(watch(file.as_fd().into(), VnodeEvents::all())).expect("watch");
        std::fs::remove_file(&b).expect("unlink last");
        assert!(seen(&only(engine)).contains(VnodeEvents::DELETE));
    });
}

/// A directory reports an entry added or removed as a write.
#[test]
fn a_directory_reports_entries_as_writes() {
    each(&[KQUEUE], |engine| {
        let scratch = Scratch::new("vnode-dir");
        let _ticket =
            engine.submit(watch(scratch.dir.as_fd().into(), VnodeEvents::WRITE)).expect("watch");
        drop(file_in(&scratch));
        assert_eq!(seen(&only(engine)), VnodeEvents::WRITE);
    });
}

/// Changes before delivery coalesce into one completion, and only the
/// requested events are reported, though the kernel adds those that came
/// with one.
#[test]
fn changes_coalesce_into_the_requested_events() {
    each(&[KQUEUE], |engine| {
        let scratch = Scratch::new("vnode-mask");
        let file = file_in(&scratch);
        let _ticket = engine.submit(watch(file.as_fd().into(), VnodeEvents::WRITE)).expect("watch");
        chmod(&file, 0o600);
        quiet(engine, 50);
        put(&file, b"x");
        assert_eq!(seen(&only(engine)), VnodeEvents::WRITE, "EXTEND came along, not asked for");

        let asked = VnodeEvents::WRITE | VnodeEvents::ATTRIB | VnodeEvents::RENAME;
        let _ticket = engine.submit(watch(file.as_fd().into(), asked)).expect("watch");
        put(&file, b"y");
        chmod(&file, 0o644);
        std::fs::rename(scratch.path.join("a"), scratch.path.join("b")).expect("rename");
        // Before the engine collects it: all three in one event.
        assert_eq!(seen(&only(engine)), asked);
        assert!(engine.reap().is_none(), "one completion");
    });
}

/// Each watch registers its own duplicate, so two on one descriptor never
/// collide: both deliver, canceling one leaves the other, and a watch
/// after either ends works as the first did.
#[test]
fn watches_on_one_descriptor_are_independent() {
    each(&[KQUEUE], |engine| {
        let scratch = Scratch::new("vnode-two");
        let file = file_in(&scratch);
        let registered =
            engine.register(OwnedFd::from(file.try_clone().expect("dup"))).expect("register");
        let first = engine.submit(watch(registered.into(), VnodeEvents::ATTRIB)).expect("first");
        let second = engine.submit(watch(registered.into(), VnodeEvents::ATTRIB)).expect("second");
        chmod(&file, 0o600);
        let ended = [only(engine), only(engine)].map(|done| {
            let cookie = done.cookie;
            assert_eq!(seen(&done), VnodeEvents::ATTRIB);
            cookie
        });
        assert!(
            ended == [first.cookie(), second.cookie()]
                || ended == [second.cookie(), first.cookie()],
            "both delivered"
        );

        let canceled = engine.submit(watch(registered.into(), VnodeEvents::ATTRIB)).expect("again");
        let kept = engine.submit(watch(registered.into(), VnodeEvents::ATTRIB)).expect("again");
        let _canceling = engine.cancel(canceled);
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        core::assert_matches!(done.done, Done::WatchVnode(None));
        chmod(&file, 0o644);
        let done = only(engine);
        assert_eq!(done.cookie, kept.cookie(), "the other still delivers");
        assert_eq!(seen(&done), VnodeEvents::ATTRIB);
        assert!(engine.reap().is_none(), "the canceled watch ended once");
    });
}

/// A canceled watch ends once and never later: a change after the
/// cancellation completes only the watch that reused its slot.
#[test]
fn a_canceled_watch_never_completes_its_slot_again() {
    each(&[KQUEUE], |engine| {
        let scratch = Scratch::new("vnode-cancel");
        let file = file_in(&scratch);
        let ticket = engine.submit(watch(file.as_fd().into(), VnodeEvents::ATTRIB)).expect("watch");
        let old = ticket.cookie();
        chmod(&file, 0o600);
        let _canceling = engine.cancel(ticket);
        assert_eq!(only(engine).outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        chmod(&file, 0o600);
        quiet(engine, 50);
        let next = engine.submit(watch(file.as_fd().into(), VnodeEvents::ATTRIB)).expect("reuse");
        assert_eq!(next.cookie().slot(), old.slot(), "the slot is reused");
        quiet(engine, 50);
        chmod(&file, 0o644);
        let done = only(engine);
        assert_eq!(done.cookie, next.cookie());
        assert_eq!(seen(&done), VnodeEvents::ATTRIB);
    });
}

/// The engine keeps its duplicate: closing the caller's descriptor after
/// submission leaves the watch armed.
#[test]
fn the_watch_outlives_the_callers_descriptor() {
    each(&[KQUEUE], |engine| {
        let scratch = Scratch::new("vnode-close");
        let file = file_in(&scratch);
        let _ticket =
            engine.submit(watch(file.as_fd().into(), VnodeEvents::DELETE)).expect("watch");
        drop(file);
        std::fs::remove_file(scratch.path.join("a")).expect("unlink");
        assert_eq!(seen(&only(engine)), VnodeEvents::DELETE);
    });
}

/// Teardown with a watch in flight ends it and releases its duplicate.
#[test]
fn teardown_ends_a_pending_watch() {
    let scratch = Scratch::new("vnode-teardown");
    let file = file_in(&scratch);
    Engine::scope(&PCB, &config(KQUEUE), |engine| {
        let _ticket =
            engine.submit(watch(file.as_fd().into(), VnodeEvents::ATTRIB)).expect("watch");
    })
    .expect("engine");
    chmod(&file, 0o600);
}

/// Refusals return the operation intact: an empty set, a descriptor with
/// no vnode, and an engine without kqueue.
#[test]
fn refusals_return_the_watch_intact() {
    each(&[KQUEUE], |engine| {
        let scratch = Scratch::new("vnode-refused");
        let file = file_in(&scratch);
        let rejected =
            engine.submit(watch(file.as_fd().into(), VnodeEvents::empty())).expect_err("empty");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        core::assert_matches!(rejected.op, SyscallOp::WatchVnode { events, .. } if events.is_empty());

        let (reader, _writer) = rustix::pipe::pipe().expect("pipe");
        let rejected =
            engine.submit(watch(reader.as_fd().into(), VnodeEvents::all())).expect_err("pipe");
        assert_eq!(rejected.error.kind(), NO_VNODE);
        core::assert_matches!(rejected.op, SyscallOp::WatchVnode { .. });
        assert!(engine.reap().is_none());
    });
    each(&[POOL], |engine| {
        assert!(!engine.supports(SyscallOpKind::WatchVnode));
        let scratch = Scratch::new("vnode-pool");
        let file = file_in(&scratch);
        let rejected =
            engine.submit(watch(file.as_fd().into(), VnodeEvents::all())).expect_err("pool");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.op, SyscallOp::WatchVnode { .. });
    });
}
