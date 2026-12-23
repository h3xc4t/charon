use super::*;

#[cfg(target_os = "linux")]
mod netlink {
    use super::*;

    #[test]
    fn netlink_native_header_at_odd_offset_preserves_unknown_flags() {
        let header = NetlinkHeader::new(16, 23, NetlinkFlags::from_bits_retain(0xffff), 42, 71);
        let mut words = [0u32; 5];
        let bytes = bytemuck::cast_slice_mut::<_, u8>(&mut words);
        let mut expected = [0u8; 16];
        expected[..4].copy_from_slice(&16u32.to_ne_bytes());
        expected[4..6].copy_from_slice(&23u16.to_ne_bytes());
        expected[6..8].fill(0xff);
        expected[8..12].copy_from_slice(&42u32.to_ne_bytes());
        expected[12..].copy_from_slice(&71u32.to_ne_bytes());
        assert_eq!(header.encode(), expected);
        bytes[1..17].copy_from_slice(&expected);
        assert_eq!(NetlinkHeader::decode(&bytes[1..]), Ok(header));
    }

    #[test]
    fn netlink_errno_bounds() {
        for raw in [i32::MIN, -4096, -4095, 4095, 4096, i32::MAX] {
            let mut payload = [0_u8; size_of::<libc::nlmsgerr>()];
            payload.first_chunk_mut::<4>().expect("errno").copy_from_slice(&raw.to_ne_bytes());
            let record = NetlinkRecord {
                header: NetlinkHeader::new(36, NetlinkHeader::ERROR, NetlinkFlags::empty(), 5, 10),
                payload: &payload,
            };
            if matches!(raw, -4095 | 4095) {
                assert_eq!(record.error_code(), Ok(Some(4095)));
            } else {
                assert_eq!(record.error_code(), Err(NetlinkFrameError::MalformedErrorPayload));
                let mut tracker = NetlinkReplyTracker::new(10, 5, 1);
                assert_eq!(
                    tracker.observe(&record).expect_err("errno").kind(),
                    ErrorKind::InvalidInput
                );
            }
        }
    }

    fn push_record(
        out: &mut Vec<u8>,
        kind: u16,
        flags: NetlinkFlags,
        seq: u32,
        port_id: u32,
        payload: &[u8],
    ) {
        let raw_len = NetlinkHeader::HEADER_LEN.checked_add(payload.len()).expect("len");
        let aligned = NetlinkHeader::align_len(raw_len).expect("align");
        let hdr = NetlinkHeader::new(
            u32::try_from(raw_len).expect("fits u32"),
            kind,
            flags,
            seq,
            port_id,
        );
        out.extend_from_slice(&hdr.encode());
        out.extend_from_slice(payload);
        let pad = aligned.checked_sub(raw_len).expect("pad");
        out.resize(out.len().checked_add(pad).expect("resize"), 0);
    }

    #[test]
    fn encodes_decodes_and_tracks_multipart_and_notifications() {
        let mut wire = Vec::new();
        // Unsolicited notification (seq == 0) arrives before our solicited dump.
        push_record(&mut wire, 16, NetlinkFlags::empty(), 0, 0, &[1, 2, 3]);
        // Solicited multipart record with an unaligned 5-byte payload.
        push_record(&mut wire, 16, NetlinkFlags::MULTI, 7, 100, &[9, 8, 7, 6, 5]);
        // Solicited DONE with DUMP_INTR set.
        push_record(
            &mut wire,
            NetlinkHeader::DONE,
            NetlinkFlags::MULTI | NetlinkFlags::DUMP_INTR,
            7,
            100,
            &0_i32.to_ne_bytes(),
        );

        let mut tracker = NetlinkReplyTracker::new(100, 7, 16);
        let mut recs = NetlinkRecords::new(&wire);

        let first = recs.next().expect("notif").expect("valid notif");
        assert_eq!(tracker.observe(&first), Ok(NetlinkDisposition::Notification));
        assert!(!tracker.is_done());

        let second = recs.next().expect("item").expect("valid item");
        assert_eq!(second.payload, &[9, 8, 7, 6, 5]);
        assert_eq!(
            tracker.observe(&second),
            Ok(NetlinkDisposition::Solicited { multipart: true, interrupted: false })
        );
        assert!(tracker.is_multipart());
        assert!(!tracker.is_done());

        let third = recs.next().expect("done").expect("valid done");
        assert_eq!(
            tracker.observe(&third),
            Ok(NetlinkDisposition::SolicitedDone { interrupted: true })
        );
        assert!(tracker.is_done());
        assert!(tracker.is_interrupted());
        assert_eq!(tracker.seen_records(), 3);
        assert!(recs.next().is_none());
    }

    #[test]
    fn rejects_malformed_lengths_error_payloads_and_overflow() {
        assert_eq!(NetlinkHeader::decode(&[0; 15]), Err(NetlinkFrameError::TruncatedHeader));
        assert_eq!(NetlinkHeader::align_len(usize::MAX), None);

        let small = NetlinkHeader::new(12, 16, NetlinkFlags::empty(), 1, 1).encode();
        let mut recs = NetlinkRecords::new(&small);
        assert_eq!(recs.next(), Some(Err(NetlinkFrameError::LengthTooSmall { declared: 12 })));
        assert_eq!(recs.next(), None);

        let exceeds = NetlinkHeader::new(64, 16, NetlinkFlags::empty(), 1, 1).encode();
        let mut recs = NetlinkRecords::new(&exceeds);
        assert_eq!(
            recs.next(),
            Some(Err(NetlinkFrameError::LengthExceedsBuffer { declared: 64, available: 16 }))
        );
        assert_eq!(recs.next(), None);

        // Error record: ACK (errno = 0), EPERM (-libc::EPERM), and truncated nlmsgerr.
        let mut buf = Vec::new();
        let mut nlmsgerr_ok = [0_u8; size_of::<libc::nlmsgerr>()];
        nlmsgerr_ok.get_mut(0..4).expect("err").copy_from_slice(&0_i32.to_ne_bytes());
        push_record(&mut buf, NetlinkHeader::ERROR, NetlinkFlags::empty(), 5, 10, &nlmsgerr_ok);
        let mut nlmsgerr_perm = [0_u8; size_of::<libc::nlmsgerr>()];
        let eperm = libc::EPERM.checked_neg().expect("neg");
        nlmsgerr_perm.get_mut(0..4).expect("err").copy_from_slice(&eperm.to_ne_bytes());
        push_record(&mut buf, NetlinkHeader::ERROR, NetlinkFlags::empty(), 5, 10, &nlmsgerr_perm);
        push_record(&mut buf, NetlinkHeader::ERROR, NetlinkFlags::empty(), 5, 10, &[0; 4]);
        push_record(&mut buf, NetlinkHeader::OVERRUN, NetlinkFlags::empty(), 5, 10, &[]);

        let mut tracker = NetlinkReplyTracker::new(10, 5, 4);
        let mut recs = NetlinkRecords::new(&buf);
        assert_eq!(
            tracker.observe(&recs.next().expect("ack").expect("frame")),
            Ok(NetlinkDisposition::SolicitedAck)
        );
        core::assert_matches!(
            tracker.observe(&recs.next().expect("err").expect("frame")),
            Ok(NetlinkDisposition::SolicitedError(err)) if err.kind() == ErrorKind::PermissionDenied
        );
        assert_eq!(
            tracker
                .observe(&recs.next().expect("short").expect("frame"))
                .expect_err("short")
                .kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            tracker.observe(&recs.next().expect("overrun").expect("frame")),
            Ok(NetlinkDisposition::Overrun)
        );
        assert!(tracker.is_truncated());
        // Fifth record hits max_records == 4.
        let extra = NetlinkRecord {
            header: NetlinkHeader::new(16, NetlinkHeader::NOOP, NetlinkFlags::empty(), 5, 10),
            payload: &[],
        };
        assert_eq!(tracker.observe(&extra).expect_err("cap").kind(), ErrorKind::LimitReached);
    }
}

#[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
mod route_socket {
    use super::*;

    // The same on every system. libc does not name them on illumos.
    const ADD: i32 = 1;
    const GET: i32 = 4;
    const IFINFO: u8 = 14;

    fn encode_rt_msg(pid: i32, seq: i32, errno: i32, kind: i32) -> Vec<u8> {
        let len = RouteMessageHeader::MIN_LEN;
        let mut msg = vec![0_u8; len];
        let msglen = u16::try_from(len).expect("fits u16").to_ne_bytes();
        msg.get_mut(0..2).expect("msglen").copy_from_slice(&msglen);
        *msg.get_mut(2).expect("version") = RouteHeader::VERSION;
        *msg.get_mut(3).expect("type") = u8::try_from(kind).expect("fits u8");
        let (pid_off, seq_off, errno_off) = core::cfg_select! {
            target_os = "openbsd" => (24_usize, 28_usize, 32_usize),
            _ => (16_usize, 20_usize, 24_usize),
        };
        msg.get_mut(pid_off..)
            .and_then(|s| s.get_mut(..4))
            .expect("pid")
            .copy_from_slice(&pid.to_ne_bytes());
        msg.get_mut(seq_off..)
            .and_then(|s| s.get_mut(..4))
            .expect("seq")
            .copy_from_slice(&seq.to_ne_bytes());
        msg.get_mut(errno_off..)
            .and_then(|s| s.get_mut(..4))
            .expect("errno")
            .copy_from_slice(&errno.to_ne_bytes());
        msg
    }

    #[test]
    fn decodes_and_tracks_solicited_replies_and_notifications() {
        let mut wire = Vec::new();
        // Non-rt_msghdr notification (RTM_IFINFO, 8 bytes).
        let ifinfo_len = 8_u16.to_ne_bytes();
        wire.extend_from_slice(&[
            ifinfo_len[0],
            ifinfo_len[1],
            RouteHeader::VERSION,
            IFINFO,
            0,
            0,
            0,
            0,
        ]);
        // Unmatched rt_msghdr notification (different pid/seq).
        wire.extend_from_slice(&encode_rt_msg(999, 1, 0, ADD));
        // Matching solicited RTM_GET reply.
        wire.extend_from_slice(&encode_rt_msg(123, 7, 0, GET));

        let mut tracker = RouteReplyTracker::new(123, 7, 8);
        let mut recs = RouteRecords::new(&wire);
        assert_eq!(
            tracker.observe(&recs.next().expect("1").expect("valid")),
            Ok(RouteDisposition::Notification)
        );
        assert_eq!(
            tracker.observe(&recs.next().expect("2").expect("valid")),
            Ok(RouteDisposition::Notification)
        );
        assert!(!tracker.is_done());
        assert_eq!(
            tracker.observe(&recs.next().expect("3").expect("valid")),
            Ok(RouteDisposition::Solicited { error: None })
        );
        assert!(tracker.is_done());
        assert!(recs.next().is_none());
    }

    #[test]
    fn rejects_malformed_lengths_versions_errors_and_caps() {
        assert_eq!(RouteHeader::decode(&[0; 3]), Err(RouteFrameError::TruncatedHeader));

        let bad_ver = [8, 0, RouteHeader::VERSION.wrapping_add(1), 4, 0, 0, 0, 0];
        let mut recs = RouteRecords::new(&bad_ver);
        core::assert_matches!(recs.next(), Some(Err(RouteFrameError::UnsupportedVersion { .. })));
        assert!(recs.next().is_none());

        let too_small = [2, 0, RouteHeader::VERSION, 4];
        let mut recs = RouteRecords::new(&too_small);
        assert_eq!(recs.next(), Some(Err(RouteFrameError::LengthTooSmall { declared: 2 })));

        let exceeds = [64, 0, RouteHeader::VERSION, 4, 0, 0, 0, 0];
        let mut recs = RouteRecords::new(&exceeds);
        assert_eq!(
            recs.next(),
            Some(Err(RouteFrameError::LengthExceedsBuffer { declared: 64, available: 8 }))
        );

        let short_rtmsg =
            [8, 0, RouteHeader::VERSION, u8::try_from(GET).expect("fits"), 0, 0, 0, 0];
        let mut recs = RouteRecords::new(&short_rtmsg);
        let rec = recs.next().expect("rec").expect("prefix ok");
        core::assert_matches!(rec.route_message(), Err(RouteFrameError::TruncatedMessage { .. }));

        let err_msg = encode_rt_msg(123, 7, libc::ESRCH, GET);
        let mut tracker = RouteReplyTracker::new(123, 7, 1);
        let mut recs = RouteRecords::new(&err_msg);
        let rec = recs.next().expect("rec").expect("ok");
        core::assert_matches!(
            tracker.observe(&rec),
            Ok(RouteDisposition::Solicited { error: Some(err) }) if err.os_code() == libc::ESRCH
        );
        assert_eq!(tracker.observe(&rec).expect_err("cap").kind(), ErrorKind::LimitReached);
        tracker.mark_truncated();
        assert!(tracker.is_truncated());
    }
}
