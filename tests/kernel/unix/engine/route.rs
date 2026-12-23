//! Linux `AF_NETLINK` and BSD, Apple and System V `AF_ROUTE` sockets:
//! creation, refusal of invalid types, unprivileged queries, cancellation,
//! teardown and duplicate socket-mode restoration.

use super::*;

#[cfg(target_os = "linux")]
mod netlink_tests {
    use core::mem::offset_of;

    use super::*;
    use crate::net::{
        NetlinkAddress, NetlinkDisposition, NetlinkFlags, NetlinkHeader, NetlinkProtocol,
        NetlinkRecords, NetlinkReplyTracker, SocketName,
    };

    const IFINFOMSG_LEN: usize = 16;
    const _: () = assert!(size_of::<libc::ifinfomsg>() == IFINFOMSG_LEN);

    fn build_rtm_link_msg(
        kind: u16,
        flags: NetlinkFlags,
        seq: u32,
        ifindex: i32,
    ) -> IoBuf<Heap, Unsubmitted> {
        let total = NetlinkHeader::HEADER_LEN.checked_add(IFINFOMSG_LEN).expect("len");
        let hdr = NetlinkHeader::new(u32::try_from(total).expect("fits"), kind, flags, seq, 0);
        let mut msg = [0_u8; NetlinkHeader::HEADER_LEN + IFINFOMSG_LEN];
        msg.get_mut(..NetlinkHeader::HEADER_LEN).expect("hdr").copy_from_slice(&hdr.encode());
        let ifi_index_at = NetlinkHeader::HEADER_LEN
            .checked_add(offset_of!(libc::ifinfomsg, ifi_index))
            .expect("offset");
        msg.get_mut(ifi_index_at..)
            .and_then(|s| s.get_mut(..4))
            .expect("ifi_index")
            .copy_from_slice(&ifindex.to_ne_bytes());
        filled(&msg)
    }

    fn created_outcome(engine: &mut Engine<'_, Heap>, kind: SocketType) -> OwnedFd {
        let _ticket = engine
            .submit(SyscallOp::Socket {
                domain: SocketDomain::Netlink(NetlinkProtocol::Route),
                kind,
                setup: None,
            })
            .expect("submit");
        created(only(engine))
    }

    #[test]
    fn a_netlink_socket_binds_connects_and_dumps_links() {
        for kind in [SocketType::Datagram, SocketType::Raw] {
            each(&with_inline(), |engine| {
                let fd = created_outcome(engine, kind);
                assert_socket_flags(&fd);

                // Bind on BlockingPool (P6: non-IP/non-Unix/non-VSOCK declines Inline).
                let ticket = engine
                    .submit(SyscallOp::Bind {
                        target: fd.as_fd().into(),
                        address: NetlinkAddress::kernel().into(),
                    })
                    .expect("bind");
                assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
                assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));

                let SocketName::Netlink(local) = engine.local_address(fd.as_fd()).expect("local")
                else {
                    panic!("expected Netlink local address");
                };
                assert_ne!(local.port_id(), 0);
                assert_eq!(local.groups(), 0);

                if engine.active_backends() == POOL | BackendMask::INLINE {
                    let rejected = engine
                        .submit(SyscallOp::Connect {
                            target: fd.as_fd().into(),
                            address: NetlinkAddress::kernel().into(),
                        })
                        .expect_err("no connect route on pool-only");
                    assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
                    return;
                }

                let _ticket = engine
                    .submit(SyscallOp::Connect {
                        target: fd.as_fd().into(),
                        address: NetlinkAddress::kernel().into(),
                    })
                    .expect("connect");
                assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));

                let reg = engine.register_as::<crate::resource::Datagram>(fd).expect("register");
                let req = build_rtm_link_msg(
                    libc::RTM_GETLINK,
                    NetlinkFlags::REQUEST | NetlinkFlags::DUMP,
                    42,
                    0,
                );
                let _ticket = engine
                    .submit(SyscallOp::Send { target: reg.into(), buf: req })
                    .expect("send RTM_GETLINK");
                assert_eq!(only(engine).outcome, TerminalOutcome::Completed(32));

                let mut tracker = NetlinkReplyTracker::new(local.port_id(), 42, 1024);
                let mut saw_link = false;
                let mut buf = IoBuf::try_heap(16 * 1024).expect("heap");
                while !tracker.is_done() {
                    let _ticket =
                        engine.submit(SyscallOp::Recv { target: reg.into(), buf }).expect("recv");
                    let done = only(engine);
                    let n =
                        usize::try_from(done.outcome.to_result().expect("recv ok")).expect("fits");
                    let Done::Recv(back) = done.done else { panic!("not a recv") };
                    let slice = back.as_slice().get(..n).expect("recv len");
                    for record in NetlinkRecords::new(slice) {
                        let rec = record.expect("valid netlink frame");
                        match tracker.observe(&rec).expect("track") {
                            NetlinkDisposition::Solicited { .. } => saw_link = true,
                            NetlinkDisposition::SolicitedDone { interrupted } => {
                                if !interrupted {
                                    assert!(tracker.is_done());
                                }
                            }
                            NetlinkDisposition::SolicitedError(err) => {
                                panic!("unexpected err: {err:?}");
                            }
                            NetlinkDisposition::Notification
                            | NetlinkDisposition::Noop
                            | NetlinkDisposition::Overrun
                            | NetlinkDisposition::SolicitedAck => {}
                        }
                    }
                    buf = back.reset();
                }
                assert!(saw_link, "expected at least one interface link record");
                drop(engine.unregister(reg).expect("unregister"));
            });
        }
    }

    #[expect(clippy::panic, reason = "test helper")]
    fn assert_netlink_refuses_newlink<'e>(
        engine: &mut Engine<'e, Heap>,
        reg: Registered<'e, crate::resource::Datagram>,
        port_id: u32,
    ) {
        // SAFETY: `geteuid` takes no pointers and always succeeds.
        #[expect(unsafe_code, reason = "query current effective uid in test")]
        let unprivileged = unsafe { libc::geteuid() != 0 };
        if !unprivileged {
            return;
        }
        let req =
            build_rtm_link_msg(libc::RTM_NEWLINK, NetlinkFlags::REQUEST | NetlinkFlags::ACK, 99, 1);
        let _ticket =
            engine.submit(SyscallOp::Send { target: reg.into(), buf: req }).expect("send");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(32));

        let _ticket = engine
            .submit(SyscallOp::Recv {
                target: reg.into(),
                buf: IoBuf::try_heap(4096).expect("heap"),
            })
            .expect("recv");
        let done = only(engine);
        let n = usize::try_from(done.outcome.to_result().expect("recv ok")).expect("fits");
        let Done::Recv(buf) = done.done else { panic!("not recv") };
        let slice = buf.as_slice().get(..n).expect("recv len");
        let mut tracker = NetlinkReplyTracker::new(port_id, 99, 8);
        let mut saw_perm = false;
        for rec in NetlinkRecords::new(slice) {
            let rec = rec.expect("frame");
            if let NetlinkDisposition::SolicitedError(err) = tracker.observe(&rec).expect("obs") {
                assert_eq!(err.kind(), ErrorKind::PermissionDenied);
                saw_perm = true;
            }
        }
        assert!(saw_perm, "expected EPERM NLMSG_ERROR");
    }

    #[test]
    fn netlink_refuses_stream_unprivileged_mutation_and_zero_copy() {
        each(&with_inline(), |engine| {
            // Stream sockets on AF_NETLINK fail without effect (Rejected or Failed).
            match engine.submit(SyscallOp::Socket {
                domain: SocketDomain::Netlink(NetlinkProtocol::Route),
                kind: SocketType::Stream,
                setup: None,
            }) {
                Err(rejected) => assert_eq!(rejected.error.kind(), ErrorKind::Unsupported),
                Ok(_ticket) => core::assert_matches!(
                    only(engine).outcome,
                    TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                        if error.kind() == ErrorKind::Unsupported
                ),
            }

            if engine.active_backends() == POOL | BackendMask::INLINE {
                return;
            }

            let fd = created_outcome(engine, SocketType::Raw);
            let _ticket = engine
                .submit(SyscallOp::Bind {
                    target: fd.as_fd().into(),
                    address: NetlinkAddress::kernel().into(),
                })
                .expect("bind");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));

            let SocketName::Netlink(local) = engine.local_address(fd.as_fd()).expect("local")
            else {
                panic!("expected Netlink local");
            };
            let _ticket = engine
                .submit(SyscallOp::Connect {
                    target: fd.as_fd().into(),
                    address: NetlinkAddress::kernel().into(),
                })
                .expect("connect");
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));

            let reg = engine.register_as::<crate::resource::Datagram>(fd).expect("register");

            // SendZeroCopy declines/fails on AF_NETLINK without COPY_ZERO_COPY_SEND.
            match engine.submit(SyscallOp::SendZeroCopy { target: reg.into(), buf: filled(b"zc") })
            {
                Err(rejected) => assert_eq!(rejected.error.kind(), ErrorKind::Unsupported),
                Ok(_ticket) => {
                    let done = only(engine);
                    core::assert_matches!(
                        done.outcome,
                        TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                            if error.kind() == ErrorKind::Unsupported
                    );
                }
            }

            assert_netlink_refuses_newlink(engine, reg, local.port_id());

            // Cancellation and teardown on idle Netlink socket return buffers intact.
            let cancel_ticket = engine
                .submit(SyscallOp::Recv {
                    target: reg.into(),
                    buf: IoBuf::try_heap(256).expect("heap"),
                })
                .expect("recv");
            assert!(engine.reap().is_none());
            let _canceling = engine.cancel(cancel_ticket);
            let done = only(engine);
            assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
            let Done::Recv(buf) = done.done else { panic!("not recv") };
            assert_eq!(buf.capacity(), 256);

            let _pending = engine
                .submit(SyscallOp::Recv {
                    target: reg.into(),
                    buf: IoBuf::try_heap(128).expect("heap"),
                })
                .expect("pending teardown recv");
        });
    }

    #[test]
    fn netlink_registration_restores_duplicate_blocking_mode() {
        use rustix::net::{AddressFamily, SocketType as RawType};

        each(&POLLERS, |engine| {
            let readiness = engine.active_backends().intersects(BackendMask::ALL_READINESS);
            let sock = rustix::net::socket(AddressFamily::NETLINK, RawType::RAW, None).expect("nl");
            let dup = sock.try_clone().expect("dup");
            assert!(!nonblocking(&dup));
            let reg = engine.register_as::<crate::resource::Datagram>(sock).expect("register");
            assert_eq!(nonblocking(&dup), readiness);
            drop(engine.unregister(reg).expect("unregister"));
            assert!(!nonblocking(&dup), "unregister restores blocking mode");
        });
    }
}

#[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
mod route_tests {
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    use core::mem::offset_of;

    use super::*;
    use crate::net::RouteProtocol;
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    use crate::net::{RouteDisposition, RouteHeader, RouteRecords, RouteReplyTracker};

    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    fn build_rtm_get_loopback(kind: i32, seq: i32) -> IoBuf<Heap, Unsubmitted> {
        const _: () = assert!(offset_of!(libc::sockaddr_in, sin_family) == 1);
        let hdr_len = size_of::<libc::rt_msghdr>();
        let sin_len = size_of::<libc::sockaddr_in>();
        let total = hdr_len.checked_add(sin_len).expect("len");

        let pid = i32::try_from(std::process::id()).expect("pid fits i32");
        // Encode the named `rt_msghdr` fields at their offsets; the rest stays zero.
        let mut hdr_bytes = vec![0_u8; hdr_len];
        let mut put = |at: usize, bytes: &[u8]| {
            hdr_bytes
                .get_mut(at..)
                .and_then(|rest| rest.get_mut(..bytes.len()))
                .expect("field")
                .copy_from_slice(bytes);
        };
        put(
            offset_of!(libc::rt_msghdr, rtm_msglen),
            &u16::try_from(total).expect("fits u16").to_ne_bytes(),
        );
        put(offset_of!(libc::rt_msghdr, rtm_version), &[RouteHeader::VERSION]);
        put(offset_of!(libc::rt_msghdr, rtm_type), &[u8::try_from(kind).expect("fits u8")]);
        let flags = libc::RTF_UP | libc::RTF_GATEWAY | libc::RTF_STATIC;
        put(offset_of!(libc::rt_msghdr, rtm_flags), &flags.to_ne_bytes());
        put(offset_of!(libc::rt_msghdr, rtm_addrs), &libc::RTA_DST.to_ne_bytes());
        put(offset_of!(libc::rt_msghdr, rtm_pid), &pid.to_ne_bytes());
        put(offset_of!(libc::rt_msghdr, rtm_seq), &seq.to_ne_bytes());

        let mut sin = [0_u8; size_of::<libc::sockaddr_in>()];
        *sin.get_mut(0).expect("sin_len") = u8::try_from(sin_len).expect("fits");
        *sin.get_mut(1).expect("sin_family") = u8::try_from(libc::AF_INET).expect("fits");
        let addr_at = offset_of!(libc::sockaddr_in, sin_addr);
        sin.get_mut(addr_at..)
            .and_then(|s| s.get_mut(..4))
            .expect("sin_addr")
            .copy_from_slice(&[127, 0, 0, 1]);

        let mut buf = Vec::new();
        buf.extend_from_slice(&hdr_bytes);
        buf.extend_from_slice(&sin);
        filled(&buf)
    }

    fn created_route(engine: &mut Engine<'_, Heap>, protocol: RouteProtocol) -> OwnedFd {
        let _ticket = engine
            .submit(SyscallOp::Socket {
                domain: SocketDomain::Route(protocol),
                kind: SocketType::Raw,
                setup: None,
            })
            .expect("submit");
        created(only(engine))
    }

    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    #[test]
    fn route_socket_queries_loopback_route_and_filters_notifications() {
        for protocol in [RouteProtocol::All, RouteProtocol::Ipv4] {
            each(&with_inline(), |engine| {
                let fd = created_route(engine, protocol);
                assert_socket_flags(&fd);

                if engine.active_backends() == POOL | BackendMask::INLINE {
                    return;
                }

                let pid = i32::try_from(std::process::id()).expect("pid fits i32");
                let reg = engine.register_as::<crate::resource::Datagram>(fd).expect("register");
                let req = build_rtm_get_loopback(libc::RTM_GET, 42);
                let expected_len = req.len();
                let _ticket = engine
                    .submit(SyscallOp::Write { target: reg.into(), buf: req, offset: None })
                    .expect("write RTM_GET");
                let written = only(engine).outcome.to_result().expect("RTM_GET written");
                assert_eq!(usize::try_from(written).expect("fits"), expected_len);

                let mut tracker = RouteReplyTracker::new(pid, 42, 128);
                let mut buf = IoBuf::try_heap(4096).expect("heap");
                while !tracker.is_done() {
                    let _ticket =
                        engine.submit(SyscallOp::Recv { target: reg.into(), buf }).expect("recv");
                    let done = only(engine);
                    let n =
                        usize::try_from(done.outcome.to_result().expect("recv ok")).expect("fits");
                    let Done::Recv(back) = done.done else { panic!("not recv") };
                    let slice = back.as_slice().get(..n).expect("recv len");
                    for item in RouteRecords::new(slice) {
                        let rec = item.expect("valid route record");
                        if let RouteDisposition::Solicited { error: Some(err) } =
                            tracker.observe(&rec).expect("obs")
                        {
                            assert!(
                                err.kind() == ErrorKind::NotFound || err.kind() == ErrorKind::Other,
                                "unexpected route reply error: {err:?}"
                            );
                        }
                    }
                    buf = back.reset();
                }
                assert!(tracker.is_done());
                drop(engine.unregister(reg).expect("unregister"));
            });
        }
    }

    #[test]
    fn route_refuses_non_raw_types_unprivileged_mutation_and_cancels_cleanly() {
        each(&with_inline(), |engine| {
            for bad in [SocketType::Stream, SocketType::Datagram] {
                match engine.submit(SyscallOp::Socket {
                    domain: SocketDomain::Route(RouteProtocol::All),
                    kind: bad,
                    setup: None,
                }) {
                    Err(rejected) => assert_eq!(rejected.error.kind(), ErrorKind::Unsupported),
                    Ok(_ticket) => core::assert_matches!(
                        only(engine).outcome,
                        TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                            if error.kind() == ErrorKind::Unsupported
                    ),
                }
            }

            if engine.active_backends() == POOL | BackendMask::INLINE {
                return;
            }

            let fd = created_route(engine, RouteProtocol::All);
            let reg = engine.register_as::<crate::resource::Datagram>(fd).expect("register");

            // Too-short write fails without blocking or corrupting the socket.
            let _ticket = engine
                .submit(SyscallOp::Write { target: reg.into(), buf: filled(&[1, 2]), offset: None })
                .expect("write short");
            core::assert_matches!(
                only(engine).outcome,
                TerminalOutcome::Failed {
                    effect: FailureEffect::NoEffect | FailureEffect::Uncertain,
                    ..
                }
            );

            // Unprivileged RTM_DELETE fails at write or returns a non-zero reply.
            #[cfg(any(target_os = "macos", target_os = "freebsd"))]
            {
                // SAFETY: `geteuid` takes no pointers and always succeeds.
                #[expect(unsafe_code, reason = "query effective uid in test")]
                let unprivileged = unsafe { libc::geteuid() != 0 };
                if unprivileged {
                    let del = build_rtm_get_loopback(libc::RTM_DELETE, 77);
                    let _ticket = engine
                        .submit(SyscallOp::Write { target: reg.into(), buf: del, offset: None })
                        .expect("write RTM_DELETE");
                    let outcome = only(engine).outcome;
                    assert!(
                        matches!(
                            outcome,
                            TerminalOutcome::Failed { error, .. }
                                if error.kind() == ErrorKind::PermissionDenied
                                    || error.kind() == ErrorKind::InvalidInput
                        ) || matches!(outcome, TerminalOutcome::Completed(_)),
                        "unexpected outcome for RTM_DELETE: {outcome:?}"
                    );
                }
            }

            drop(engine.unregister(reg).expect("unregister"));

            // Cancellation and teardown on a fresh idle AF_ROUTE socket.
            let idle = created_route(engine, RouteProtocol::All);
            let idle_reg = engine.register_as::<crate::resource::Datagram>(idle).expect("reg idle");
            let ticket = engine
                .submit(SyscallOp::Recv {
                    target: idle_reg.into(),
                    buf: IoBuf::try_heap(256).expect("heap"),
                })
                .expect("recv");
            if let Some(done) = engine.reap() {
                // Concurrent kernel routing/interface notification arrived before cancel.
                assert_eq!(done.cookie, ticket.cookie());
            } else {
                let _canceling = engine.cancel(ticket);
                let done = only(engine);
                assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
                let Done::Recv(buf) = done.done else { panic!("not recv") };
                assert_eq!(buf.capacity(), 256);
            }

            let _pending = engine
                .submit(SyscallOp::Recv {
                    target: idle_reg.into(),
                    buf: IoBuf::try_heap(128).expect("heap"),
                })
                .expect("teardown recv");
        });
    }

    #[cfg_attr(
        any(target_os = "netbsd", target_os = "openbsd"),
        ignore = "typed datagram sockets cannot be registered here"
    )]
    #[test]
    fn route_registration_restores_duplicate_blocking_mode() {
        each(&POLLERS, |engine| {
            let readiness = engine.active_backends().intersects(BackendMask::ALL_READINESS);
            let sock = crate::sys::os::new_socket(
                SocketDomain::Route(RouteProtocol::All),
                SocketType::Raw,
            )
            .expect("route socket");
            rustix::io::ioctl_fionbio(&sock, false).expect("blocking");
            let dup = sock.try_clone().expect("dup");
            assert!(!nonblocking(&dup));
            let reg = engine.register_as::<crate::resource::Datagram>(sock).expect("register");
            assert_eq!(nonblocking(&dup), readiness);
            drop(engine.unregister(reg).expect("unregister"));
            assert!(!nonblocking(&dup), "unregister restores blocking mode");
        });
    }
}
