use super::*;

/// Fixed-table entries are removed only after both registrations are
/// known to be idle. The pair can then run on the destination.
#[cfg(target_os = "linux")]
#[test]
fn descriptor_pair_detaches_two_io_uring_fixed_files() {
    use crate::op::Endpoint;
    use crate::resource::Seekable;

    let pair = Engine::<Heap>::scope(&PCB, &config(URING), |engine| {
        assert_eq!(engine.active_backends(), URING);
        let from = scratch_file();
        assert_eq!(rustix::io::pwrite(&from, b"x", 0).expect("seed source"), 1);
        let from = engine.register_as::<Seekable>(from).expect("source");
        let to = engine.register_as::<Seekable>(scratch_file()).expect("target");
        if !matches!(engine.attachment_of(from), Some(Attachment::Fixed(_))) {
            return None;
        }
        assert!(matches!(engine.attachment_of(to), Some(Attachment::Fixed(_))));
        let op = SyscallOp::Transfer {
            from: Endpoint::Seekable { file: from, offset: 0 },
            to: Endpoint::Seekable { file: to, offset: 0 },
            len: 1,
        };
        let pair = engine.detach_pair(&PCB, from, to, op).expect("detach both");
        assert_eq!(engine.attachment_of(from), None);
        assert_eq!(engine.attachment_of(to), None);
        Some(pair)
    })
    .expect("io_uring engine");
    let Some(pair) = pair else { return };
    Engine::<Heap>::scope(&PCB, &config(URING), |engine| {
        let adopted = engine.adopt_pair(pair).expect("adopt both");
        let _ticket = engine.submit(adopted.op).expect("transfer");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(1));
        let _ticket = engine.submit(read_op(adopted.second.into(), 1)).expect("read target");
        core::assert_matches!(only(engine).done, Done::Read(buf) if buf.as_slice() == b"x");
    })
    .expect("destination engine");
}

/// A real kernel error removing the second fixed slot leaves both
/// original registrations usable and allows the caller to retry.
#[cfg(target_os = "linux")]
#[test]
fn descriptor_pair_keeps_both_ids_after_second_fixed_file_update_fails() {
    use crate::op::Endpoint;
    use crate::resource::Seekable;

    Engine::<Heap>::scope(&PCB, &config(URING), |engine| {
        assert_eq!(engine.active_backends(), URING);
        let seed = |byte| {
            let file = scratch_file();
            assert_eq!(rustix::io::pwrite(&file, &[byte], 0).expect("seed file"), 1);
            file
        };
        let from = engine.register_as::<Seekable>(seed(b'a')).expect("source");
        let to = engine.register_as::<Seekable>(seed(b'b')).expect("target");
        if !matches!(engine.attachment_of(from), Some(Attachment::Fixed(_))) {
            return;
        }
        let id = to.id();
        let file = engine.files.get_mut(id.index, id.generation).expect("live target");
        let actual = core::mem::replace(&mut file.attachment, Attachment::Fixed(i32::MAX));
        assert!(matches!(actual, Attachment::Fixed(_)));
        let op = SyscallOp::Transfer {
            from: Endpoint::Seekable { file: from, offset: 0 },
            to: Endpoint::Seekable { file: to, offset: 0 },
            len: 1,
        };
        let rejected = engine.detach_pair(&PCB, from, to, op).expect_err("second update refused");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        assert_eq!(engine.attachment_of(from), Some(Attachment::Plain));
        // The rejected native update left the real fixed entry untouched.
        engine.files.get_mut(id.index, id.generation).expect("live target").attachment = actual;
        for (id, expected) in [(from, b'a'), (to, b'b')] {
            let ticket = engine.submit(read_op(id.into(), 1)).expect("read original ID");
            assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::LinuxIoUring));
            core::assert_matches!(only(engine).done, Done::Read(buf) if buf.as_slice() == [expected]);
        }
        drop(engine.detach_pair(&PCB, from, to, rejected.op).expect("retry with original operands"));
    })
    .expect("io_uring engine");
}

/// Pair adoption uses ordinary descriptors even when io_uring has a fixed
/// table. Both registrations remain usable through a round trip.
#[cfg(target_os = "linux")]
#[test]
fn descriptor_pair_adopts_into_io_uring_as_ordinary_descriptors() {
    use crate::op::Endpoint;
    use crate::resource::Seekable;

    let pair = Engine::<Heap>::scope(&PCB, &config(POOL), |engine| {
        let from = engine.register_as::<Seekable>(scratch_file()).expect("source");
        let to = engine.register_as::<Seekable>(scratch_file()).expect("target");
        let op = SyscallOp::Transfer {
            from: Endpoint::Seekable { file: from, offset: 0 },
            to: Endpoint::Seekable { file: to, offset: 0 },
            len: 1,
        };
        engine.detach_pair(&PCB, from, to, op).expect("detach pair")
    })
    .expect("pool engine");
    Engine::<Heap>::scope(&PCB, &config(URING), |engine| {
        assert_eq!(engine.active_backends(), URING);
        let adopted = engine.adopt_pair(pair).expect("adopt pair");
        assert_eq!(engine.attachment_of(adopted.first), Some(Attachment::Plain));
        assert_eq!(engine.attachment_of(adopted.second), Some(Attachment::Plain));
        let _ticket = engine.submit(read_op(adopted.first.into(), 1)).expect("read");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        let _ticket = engine.submit(read_op(adopted.second.into(), 1)).expect("read");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
        drop(engine.unregister(adopted.second).expect("free second slot"));
        let replacement =
            engine.register_as::<Seekable>(scratch_file()).expect("fresh registration");
        let op = SyscallOp::Transfer {
            from: Endpoint::Seekable { file: adopted.first, offset: 0 },
            to: Endpoint::Seekable { file: replacement, offset: 0 },
            len: 1,
        };
        drop(
            engine
                .detach_pair(&PCB, adopted.first, replacement, op)
                .expect("detach with at most one fixed file"),
        );
    })
    .expect("io_uring engine");
}

/// Linux has no vnode watch yet: every primary refuses it intact.
#[cfg(target_os = "linux")]
#[test]
fn linux_refuses_a_vnode_watch_intact() {
    use crate::op::VnodeEvents;
    each(&ALL, |engine| {
        let file = scratch_file();
        let op = SyscallOp::WatchVnode { target: file.as_fd().into(), events: VnodeEvents::all() };
        let rejected = engine.submit(op).expect_err("no route");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.op, SyscallOp::WatchVnode { events, .. } if events.is_all());
    });
}

/// A portable chain still uses the native route for a link deadline.
#[cfg(target_os = "linux")]
#[test]
fn portable_chain_uses_native_deadline_on_io_uring() {
    each(&[URING], |engine| {
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let reader = engine.register(reader).expect("register pipe");
        let tickets = engine
            .submit_portable_chain([
                read_op(reader.into(), 1),
                SyscallOp::LinkTimeout { duration: Duration::from_millis(20) },
            ])
            .expect("native deadline");
        let done = graph_done(engine, &tickets);
        assert_eq!(outcomes_of(&done), [SKIPPED, TerminalOutcome::Completed(0)]);
    });
}
