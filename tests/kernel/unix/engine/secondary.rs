//! End-to-end coexistence tests for optional secondary backends alongside real
//! Linux/Unix primaries (`io_uring`, `epoll`, `kqueue`, `BlockingPool`).
//!
//! Covers secondary backend completion and registration integration (`docs/architecture.md`):
//! - failed probe leaves active backends and primary/pool routing intact;
//! - cross-thread secondary completion wakes a real blocking primary (`Notifier`)
//!   with zero lost wakeups;
//! - duplicate, stale-generation, and foreign-backend completions are filtered
//!   at the secondary boundary without panicking or corrupting live slots;
//! - bounded secondary queue saturation returns `Busy` intact without spilling
//!   to lower-priority backends;
//! - per-descriptor capability loss degrades only the declining secondary while
//!   preserving primary/pool fallback, and secondary-held descriptors refuse
//!   `unregister` with `Busy` until terminal completion;
//! - cross-driver cancellation routes strictly to the owning driver;
//! - scope teardown cancels and drains both primary and secondary cleanly.

use core::time::Duration;
use std::os::fd::AsRawFd as _;

use super::*;
use crate::coverage::KindSet;
use crate::op::VnodeEvents;
use crate::resource::{Seekable, Sequential};
use crate::sys::secondary::prototype::Spec;

/// The prototype's label: `WatchVnode`'s routing row lists it, it ranks
/// ahead of the kqueue primaries that accept `WatchVnode`, and no Unix host
/// activates it otherwise, so the secondary is offered every watch first.
const PROTOTYPE: Backend = Backend::WinIocp;
const _: () = assert!(
    PROTOTYPE.index() < Backend::DarwinKqueue.index()
        && PROTOTYPE.index() < Backend::BsdKqueue.index()
);

#[test]
fn secondary_failed_probe_preserves_primary_and_pool_routing() {
    each(&ALL, |engine| {
        let before = engine.active_backends();
        let ctrl = engine.install_prototype_secondary(Spec {
            backend: PROTOTYPE,
            kinds: KindSet::of(&[SyscallOpKind::WatchVnode]),
            capacity: 4,
            probe_ok: false,
            auto_cancel: true,
            decline_fd: None,
        });
        assert!(ctrl.is_none(), "failed probe must not activate secondary");
        assert_eq!(engine.active_backends(), before);
        assert!(!engine.active_backends().contains(PROTOTYPE.mask()));
    });
}

#[test]
fn secondary_wakes_primary_filters_duplicates_and_stale_and_cancels_across_drivers() {
    each(&ALL, |engine| {
        let ctrl = engine
            .install_prototype_secondary(Spec {
                backend: PROTOTYPE,
                kinds: KindSet::of(&[SyscallOpKind::WatchVnode]),
                capacity: 2,
                probe_ok: true,
                auto_cancel: true,
                decline_fd: None,
            })
            .expect("prototype secondary");
        assert!(engine.active_backends().contains(PROTOTYPE.mask()));
        assert!(engine.supports(SyscallOpKind::WatchVnode));
        #[cfg(target_os = "linux")]
        engine.decline_on_linux_primary(SyscallOpKind::WatchVnode);

        let file = scratch_file();
        let file_reg = engine.register_as::<Seekable>(file).expect("register file");

        // 1. Cross-thread wakeup through the real primary Notifier (io_uring
        //    eventfd / epoll eventfd / kqueue EVFILT_USER / pool wake channel).
        let ticket = engine
            .submit(SyscallOp::WatchVnode { target: file_reg.into(), events: VnodeEvents::WRITE })
            .expect("submit watch to secondary");
        let cookie = ticket.cookie();

        // While secondary holds the descriptor, unregister must report Busy.
        assert_eq!(
            engine.unregister(file_reg).expect_err("held by secondary").kind(),
            ErrorKind::Busy
        );

        // Post completion from another thread while the engine blocks in wait().
        let done = thread::scope(|scope| {
            let handle = thread::Builder::new()
                .spawn_scoped(scope, || {
                    thread::sleep(Duration::from_millis(15));
                    ctrl.post(Event::new(cookie, Ok(VnodeEvents::WRITE.bits())));
                    // Immediately inject a duplicate completion for the same cookie.
                    ctrl.post(Event::new(cookie, Ok(VnodeEvents::WRITE.bits())));
                })
                .expect("spawn");

            let done = engine.wait().expect("wait").expect("completion");
            handle.join().expect("poster join");
            done
        });
        assert_eq!(done.cookie, cookie);
        assert_eq!(done.outcome, TerminalOutcome::Completed(VnodeEvents::WRITE.bits()));
        core::assert_matches!(done.done, Done::WatchVnode(Some(ev)) if ev == VnodeEvents::WRITE);
        assert!(engine.reap().is_none(), "duplicate completion must be filtered");

        // 2. Slot reuse + stale-generation completion injection + queue pressure (Busy).
        let t1 = engine
            .submit(SyscallOp::WatchVnode { target: file_reg.into(), events: VnodeEvents::WRITE })
            .expect("submit t1");
        let t2 = engine
            .submit(SyscallOp::WatchVnode { target: file_reg.into(), events: VnodeEvents::WRITE })
            .expect("submit t2");
        assert_ne!(t1.cookie(), cookie, "slot generation bumped on reuse");

        // Queue capacity is 2: third submit must fail with Busy intact.
        let busy = engine
            .submit(SyscallOp::WatchVnode { target: file_reg.into(), events: VnodeEvents::WRITE })
            .expect_err("secondary full");
        assert_eq!(busy.error.kind(), ErrorKind::Busy);

        // Inject stale cookie from first generation — must be ignored cleanly.
        ctrl.post(Event::new(cookie, Ok(VnodeEvents::WRITE.bits())));
        assert!(engine.reap().is_none(), "stale generation completion must be filtered");

        // 3. Cross-driver cancellation: primary pipe read + secondary watch.
        if engine
            .active_backends()
            .intersects(BackendMask::LINUX_IO_URING | BackendMask::LINUX_EPOLL)
        {
            let (reader, _writer) = std::io::pipe().expect("pipe");
            let pipe_reg = engine.register_as::<Sequential>(reader).expect("reg pipe");
            let primary_ticket = engine
                .submit(SyscallOp::Read {
                    target: pipe_reg.into(),
                    buf: IoBuf::try_heap(16).expect("heap"),
                    offset: None,
                })
                .expect("submit primary pipe read");

            // Inject a foreign-backend cookie (owned by Primary) through Secondary: ignored.
            ctrl.post(Event::new(primary_ticket.cookie(), Ok(0)));
            assert!(engine.reap().is_none(), "foreign-backend cookie must be rejected");

            // Cancel t1 on Secondary: Primary pipe read stays running.
            let t1_cookie = t1.cookie();
            let _t1_c = engine.cancel(t1);
            let c1 = engine.wait().expect("wait c1").expect("c1 done");
            assert_eq!(c1.cookie, t1_cookie);
            assert_eq!(ctrl.canceled(), vec![t1_cookie]);
            assert_eq!(engine.in_flight(), 2, "t2 + primary read remain in flight");

            // Cancel primary read: Secondary does not see a cancel for primary_ticket.
            let p_cookie = primary_ticket.cookie();
            let _p_c = engine.cancel(primary_ticket);
            let cp = engine.wait().expect("wait primary cancel").expect("cp done");
            assert_eq!(cp.cookie, p_cookie);
            assert!(!ctrl.canceled().contains(&p_cookie));

            drop(engine.unregister(pipe_reg).expect("unreg pipe"));
        } else {
            let _t1_c = engine.cancel(t1);
            let _ = engine.wait().expect("wait c1").expect("c1 done");
        }

        // Complete t2 and verify descriptor can now be unregistered cleanly.
        ctrl.post(Event::new(t2.cookie(), Ok(VnodeEvents::WRITE.bits())));
        let c2 = engine.wait().expect("wait c2").expect("c2 done");
        assert_eq!(c2.cookie, t2.cookie());
        assert_eq!(engine.in_flight(), 0);
        drop(engine.unregister(file_reg).expect("unregister succeeds once secondary finishes"));
    });
}

// The test opens direct files, which OpenBSD refuses.
#[cfg(not(target_os = "openbsd"))]
#[test]
fn secondary_capability_loss_falls_back_while_queue_full_never_spills() {
    // On EPOLL and POOL, LinuxLibaio has higher priority than BlockingPool for
    // ReadDirect, allowing us to test both capability-loss fallback and
    // no-spill Busy under saturation.
    let primaries = [READINESS, POOL];
    each(&primaries, |engine| {
        let scratch = DirectScratch::new("secondary");
        let open_direct = |engine: &mut Engine<'_, _>, name: &str| {
            let _t = engine
                .submit(SyscallOp::OpenAt {
                    dir: Some(scratch.dir.as_fd().into()),
                    path: path(name),
                    access: FileAccess::ReadWrite,
                    disposition: Disposition::CreateNew,
                    setup: crate::options::OpenSetup::direct(),
                })
                .expect("submit OpenAt(Direct)");
            created(only(engine))
        };

        let declined_file = open_direct(engine, "declined");
        let declined_raw = declined_file.as_raw_fd();
        let accepted_file = open_direct(engine, "accepted");

        let ctrl = engine
            .install_prototype_secondary(Spec {
                backend: Backend::LinuxLibaio,
                kinds: KindSet::of(&[SyscallOpKind::ReadDirect]),
                capacity: 1,
                probe_ok: true,
                auto_cancel: true,
                decline_fd: Some(declined_raw),
            })
            .expect("install libaio prototype");

        let declined_reg = engine.register_as::<Seekable>(declined_file).expect("reg declined");
        let accepted_reg = engine.register_as::<Seekable>(accepted_file).expect("reg accepted");

        let align = engine.direct_align(declined_reg).expect("align").expect("direct align");
        let chunk = align.len_align().get().max(align.offset_align().get()).max(4096);
        let expected_u32 = u32::try_from(chunk).expect("chunk fits u32");
        let aligned =
            || IoBuf::new(Heap::aligned(chunk, align.mem_align().get()).expect("aligned"));

        // Seed the declined file via WriteDirect so ReadDirect reads a full chunk.
        let mut seed = aligned();
        seed.fill_from(&vec![0x5A_u8; chunk]);
        let _wt = engine
            .submit(SyscallOp::WriteDirect { target: declined_reg.into(), buf: seed, offset: 0 })
            .expect("seed declined file");
        let wdone = only(engine);
        assert_eq!(wdone.outcome, TerminalOutcome::Completed(expected_u32));

        // 1. Declined file falls through capability loss to BlockingPool and reads real data.
        let t_pool = engine
            .submit(SyscallOp::ReadDirect {
                target: declined_reg.into(),
                buf: aligned(),
                offset: 0,
            })
            .expect("declined fd falls through to pool");
        let done_pool = engine.wait().expect("wait pool").expect("pool completion");
        assert_eq!(done_pool.cookie, t_pool.cookie());
        assert_eq!(done_pool.outcome, TerminalOutcome::Completed(expected_u32));
        assert_eq!(
            engine.drivers.secondary(Backend::LinuxLibaio).expect("prototype").in_flight(),
            0
        );

        // 2. Accepted file routes to secondary (capacity = 1).
        let t_sec = engine
            .submit(SyscallOp::ReadDirect {
                target: accepted_reg.into(),
                buf: aligned(),
                offset: 0,
            })
            .expect("accepted fd routes to secondary");
        assert_eq!(
            engine.drivers.secondary(Backend::LinuxLibaio).expect("prototype").in_flight(),
            1
        );

        // 3. Second ReadDirect on accepted file hits queue-full Busy and MUST NOT
        //    spill to BlockingPool (AGENTS.md §7).
        let busy = engine
            .submit(SyscallOp::ReadDirect {
                target: accepted_reg.into(),
                buf: aligned(),
                offset: 0,
            })
            .expect_err("saturated secondary must return Busy without spilling");
        assert_eq!(busy.error.kind(), ErrorKind::Busy);

        // Complete secondary op cleanly.
        ctrl.post(Event::new(t_sec.cookie(), Ok(0)));
        let done_sec = engine.wait().expect("wait sec").expect("sec completion");
        assert_eq!(done_sec.cookie, t_sec.cookie());
        assert_eq!(
            engine.drivers.secondary(Backend::LinuxLibaio).expect("prototype").in_flight(),
            0
        );
    });
}

#[test]
fn secondary_scope_teardown_cancels_and_drains_both_drivers() {
    each(&ALL, |engine| {
        let _ctrl = engine
            .install_prototype_secondary(Spec {
                backend: PROTOTYPE,
                kinds: KindSet::of(&[SyscallOpKind::WatchVnode]),
                capacity: 4,
                probe_ok: true,
                auto_cancel: true,
                decline_fd: None,
            })
            .expect("prototype secondary");
        #[cfg(target_os = "linux")]
        engine.decline_on_linux_primary(SyscallOpKind::WatchVnode);
        let file = scratch_file();
        let file_reg = engine.register_as::<Seekable>(file).expect("register file");
        let _w1 = engine
            .submit(SyscallOp::WatchVnode { target: file_reg.into(), events: VnodeEvents::WRITE })
            .expect("submit watch 1");
        let _w2 = engine
            .submit(SyscallOp::WatchVnode { target: file_reg.into(), events: VnodeEvents::WRITE })
            .expect("submit watch 2");
        if engine
            .active_backends()
            .intersects(BackendMask::LINUX_IO_URING | BackendMask::LINUX_EPOLL)
        {
            let (reader, _writer) = std::io::pipe().expect("pipe");
            let pipe_reg = engine.register_as::<Sequential>(reader).expect("reg pipe");
            let _r = engine
                .submit(SyscallOp::Read {
                    target: pipe_reg.into(),
                    buf: IoBuf::try_heap(16).expect("heap"),
                    offset: None,
                })
                .expect("submit pipe read");
        }
        // Returning from `each` runs Engine::drop -> drain(), which must cancel
        // and drain both Primary and Secondary to quiescence without hanging.
    });
}

/// A graph node the secondary accepts keeps its descriptor held, as a
/// direct submit does, until its terminal completion.
#[test]
fn secondary_graph_node_holds_its_descriptor_until_completion() {
    each(&ALL, |engine| {
        let ctrl = engine
            .install_prototype_secondary(Spec {
                backend: PROTOTYPE,
                kinds: KindSet::of(&[SyscallOpKind::WatchVnode]),
                capacity: 1,
                probe_ok: true,
                auto_cancel: true,
                decline_fd: None,
            })
            .expect("prototype secondary");
        #[cfg(target_os = "linux")]
        engine.decline_on_linux_primary(SyscallOpKind::WatchVnode);
        let file_reg = engine.register_as::<Seekable>(scratch_file()).expect("register file");
        let graph = OpGraph::build(|graph| {
            graph.add(
                SyscallOp::WatchVnode { target: file_reg.into(), events: VnodeEvents::WRITE },
                &[],
            )?;
            Ok::<_, Rejected<'_, '_, Heap>>(())
        })
        .expect("build graph");
        let tickets = engine.submit_graph(graph).expect("submit graph");
        let cookie = tickets.first().expect("ticket").cookie();
        assert_eq!(
            engine.unregister(file_reg).expect_err("held by secondary").kind(),
            ErrorKind::Busy
        );
        ctrl.post(Event::new(cookie, Ok(VnodeEvents::WRITE.bits())));
        let done = engine.wait().expect("wait").expect("completion");
        assert_eq!(done.cookie, cookie);
        drop(engine.unregister(file_reg).expect("released at completion"));
    });
}

/// A secondary keeps no reference to a two-file request's input, so the
/// engine holds both files. The prototype is labelled io_uring, which
/// `Splice`'s routing row lists ahead of the pool and which a pool-only
/// engine never activates.
#[cfg(target_os = "linux")]
#[test]
fn secondary_two_file_request_holds_its_input_until_completion() {
    each(&[POOL], |engine| {
        let ctrl = engine
            .install_prototype_secondary(Spec {
                backend: Backend::LinuxIoUring,
                kinds: KindSet::of(&[SyscallOpKind::Splice]),
                capacity: 1,
                probe_ok: true,
                auto_cancel: true,
                decline_fd: None,
            })
            .expect("prototype secondary");
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let from = engine.register_as::<Sequential>(reader).expect("register pipe");
        let to = engine.register_as::<Seekable>(scratch_file()).expect("register file");
        let ticket = engine
            .submit(SyscallOp::Splice {
                from: from.into(),
                from_offset: None,
                to: to.into(),
                to_offset: Some(0),
                len: 16,
            })
            .expect("submit splice to secondary");
        let cookie = ticket.cookie();
        assert_eq!(engine.unregister(from).expect_err("input held").kind(), ErrorKind::Busy);
        assert_eq!(engine.unregister(to).expect_err("output held").kind(), ErrorKind::Busy);
        ctrl.post(Event::new(cookie, Ok(0)));
        let done = engine.wait().expect("wait").expect("completion");
        assert_eq!(done.cookie, cookie);
        drop(engine.unregister(from).expect("input released"));
        drop(engine.unregister(to).expect("output released"));
    });
}

/// Adoption registers with the secondary as `register` does, so a
/// descriptor the secondary declines stays off it after detach and adopt.
#[test]
fn adopted_descriptor_keeps_the_secondary_decline() {
    each(&ALL, |engine| {
        let file = scratch_file();
        let raw = file.as_raw_fd();
        let _ctrl = engine
            .install_prototype_secondary(Spec {
                backend: PROTOTYPE,
                kinds: KindSet::of(&[SyscallOpKind::WatchVnode]),
                capacity: 1,
                probe_ok: true,
                auto_cancel: true,
                decline_fd: Some(raw),
            })
            .expect("prototype secondary");
        #[cfg(target_os = "linux")]
        engine.decline_on_linux_primary(SyscallOpKind::WatchVnode);
        let registered = engine.register_as::<Seekable>(file).expect("register file");
        let parcel = engine.detach(&PCB, registered).expect("detach");
        let adopted = engine.adopt(parcel).map_err(|(error, _)| error).expect("adopt");
        let submitted = engine
            .submit(SyscallOp::WatchVnode { target: adopted.into(), events: VnodeEvents::WRITE });
        assert_eq!(
            engine.drivers.secondary(PROTOTYPE).expect("prototype").in_flight(),
            0,
            "declined descriptor must skip the secondary"
        );
        // Linux primaries were told to decline WatchVnode above; kqueue watches it.
        if let Ok(ticket) = submitted {
            let _cancel = engine.cancel(ticket);
            let _ = engine.wait().expect("wait").expect("cancel completion");
        }
        drop(engine.unregister(adopted).expect("unregister"));
    });
}

#[test]
fn registered_and_bridged_secondaries_share_one_wait_target() {
    use crate::sys::secondary::{BridgeWake, WaitBridge, prototype::Wake};
    use crossbeam_channel::{bounded, select};

    thread::scope(|scope| {
        let controllers = core::cell::RefCell::new(Vec::new());
        each(&ALL, |engine| {
            let (ready, source) = bounded(1);
            let (stop, stopped) = bounded::<()>(0);
            let (forwarded, forwarded_rx) = bounded::<()>(1);
            let wake = BridgeWake::new(
                engine.remote.notifier.try_clone().expect("clone notifier"),
                engine.remote.pool.clone(),
            );
            let bridge = WaitBridge::start(
                scope,
                wake,
                move |wake| {
                    loop {
                        select! {
                            recv(stopped) -> _ => break,
                            recv(source) -> result => {
                                if result.is_err() {
                                    break;
                                }
                                wake.signal();
                                forwarded.try_send(()).ok();
                            }
                        }
                    }
                },
                move || drop(stop),
            )
            .expect("scoped bridge");
            let bridged = engine
                .install_prototype(
                    Spec {
                        backend: PROTOTYPE,
                        kinds: KindSet::of(&[SyscallOpKind::WatchVnode]),
                        capacity: 1,
                        probe_ok: true,
                        auto_cancel: true,
                        decline_fd: None,
                    },
                    Wake::Bridge(ready),
                    Some(bridge),
                )
                .expect("bridged backend");
            let registered_backend = if engine.active_backends().contains(BackendMask::LINUX_EPOLL)
            {
                Backend::LinuxIoUring
            } else {
                Backend::WinIoRing
            };
            let registered = engine
                .install_prototype_secondary(Spec {
                    backend: registered_backend,
                    kinds: KindSet::of(&[SyscallOpKind::Read]),
                    capacity: 1,
                    probe_ok: true,
                    auto_cancel: true,
                    decline_fd: None,
                })
                .expect("direct backend");
            let file = engine.register_as::<Seekable>(scratch_file()).expect("file");
            #[cfg(target_os = "linux")]
            engine.decline_on_linux_primary(SyscallOpKind::WatchVnode);
            let watch = engine
                .submit(SyscallOp::WatchVnode { target: file.into(), events: VnodeEvents::WRITE })
                .expect("watch");
            let (reader, _writer) = std::io::pipe().expect("pipe");
            let pipe = engine.register_as::<Sequential>(reader).expect("pipe");
            #[cfg(target_os = "linux")]
            engine.decline_on_uring(SyscallOpKind::Read);
            let read = engine.submit(read_op(pipe.into(), 1)).expect("read");
            assert_eq!(engine.backend_of(watch.cookie()), Some(PROTOTYPE));
            assert_eq!(engine.backend_of(read.cookie()), Some(registered_backend));
            let read_cookie = read.cookie();
            let watch_cookie = watch.cookie();
            assert!(engine.reap().is_none());
            thread::scope(|inner| {
                let producer = inner.spawn(|| {
                    thread::sleep(Duration::from_millis(10));
                    assert!(bridged.post(Event::new(watch_cookie, Ok(VnodeEvents::WRITE.bits()))));
                    forwarded_rx
                        .recv_timeout(Duration::from_secs(3))
                        .expect("bridge forwarded wake");
                });
                assert_eq!(
                    engine.wait().expect("bridged wait").expect("watch").cookie,
                    watch_cookie
                );
                producer.join().expect("producer");
            });
            let _read = engine.cancel(read);
            let completion = engine.wait().expect("direct wait").expect("read");
            assert_eq!(completion.cookie, read_cookie);
            assert_eq!(registered.canceled(), vec![read_cookie]);
            // The source sender outlives the engine. Only its interrupt
            // can stop the bridge's idle wait at teardown.
            controllers.borrow_mut().push(bridged);
        });
    });
}
