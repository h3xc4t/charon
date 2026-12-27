#![expect(
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "end-to-end TLS record and crypto test scenarios assert indexed completion slices"
)]

use alloc::sync::Arc;

use super::*;
use crate::crypto::{
    AEAD_TAG_LEN, AeadAad, AeadAlgorithm, AeadKey, AeadNonce, HashAlgorithm, TLS_MAX_PLAINTEXT_LEN,
    TLS_RECORD_OVERHEAD, TlsRecordCipher, TlsTrafficKey,
};
use crate::graph::KernelTls;
use crate::net::{TlsContentType, TlsDirection};

fn tls_config(backends: BackendMask) -> Config {
    let mask = if cfg!(feature = "rayon") {
        backends | BackendMask::INLINE | BackendMask::CPU_BOUND
    } else {
        backends | BackendMask::INLINE
    };
    config(mask).with_capacity(32).with_handoff_buffers(16).with_handoff_buffer_size(32 * 1024)
}

fn each_tls(backends: &[BackendMask], test: impl Fn(&mut Engine<'_, Heap>)) {
    for &mask in backends {
        let cfg = tls_config(mask);
        Engine::scope(&PCB, &cfg, |engine| {
            test(engine);
        })
        .expect("engine");
    }
}

fn test_traffic_key(alg: AeadAlgorithm, salt: u8, limit: Option<u64>) -> TlsTrafficKey {
    let key_bytes = [salt; 32];
    let key = AeadKey::from_slice(alg, &key_bytes[..alg.key_len()]).expect("key");
    let iv = [salt.wrapping_add(1); 12];
    let tk = TlsTrafficKey::new(key, iv, 0).expect("traffic key");
    match limit {
        Some(n) => tk.with_record_limit(n).expect("limit"),
        None => tk,
    }
}

#[test]
fn standalone_aead_and_hash_across_backends() {
    each_tls(&ALL, |engine| {
        for (alg, payload_len) in [
            (AeadAlgorithm::Aes128Gcm, 64_usize),
            (AeadAlgorithm::Aes256Gcm, 8192_usize),
            (AeadAlgorithm::ChaCha20Poly1305, 6144_usize),
        ] {
            let key_raw = [0x42_u8; 32];
            let key = Arc::new(AeadKey::from_slice(alg, &key_raw[..alg.key_len()]).expect("key"));
            let nonce = AeadNonce::from([0x11_u8; 12]);
            let aad = AeadAad::from_slice(b"charon-aad").expect("aad");
            let plain: Vec<u8> =
                (0..payload_len).map(|i| u8::try_from(i % 251).expect("byte")).collect();

            // Seal
            let _t = engine
                .submit(SyscallOp::AeadSeal {
                    key: Arc::clone(&key),
                    nonce,
                    aad: aad.clone(),
                    src: filled(&plain),
                    dst: IoBuf::try_heap(payload_len + AEAD_TAG_LEN).expect("heap"),
                })
                .expect("seal submit");
            let sealed = only(engine);
            let expected_ct_len = u32::try_from(payload_len + AEAD_TAG_LEN).expect("u32");
            assert_eq!(sealed.outcome, TerminalOutcome::Completed(expected_ct_len));
            let Done::Aead { src, dst: ct_buf } = sealed.done else {
                panic!("expected Done::Aead");
            };
            assert_eq!(src.as_slice(), plain.as_slice());
            let mut ct_bytes = ct_buf.as_slice().to_vec();

            // Open (valid)
            let _t = engine
                .submit(SyscallOp::AeadOpen {
                    key: Arc::clone(&key),
                    nonce,
                    aad: aad.clone(),
                    src: filled(&ct_bytes),
                    dst: IoBuf::try_heap(payload_len).expect("heap"),
                })
                .expect("open submit");
            let opened = only(engine);
            assert_eq!(
                opened.outcome,
                TerminalOutcome::Completed(u32::try_from(payload_len).expect("u32"))
            );
            let Done::Aead { dst: pt_buf, .. } = opened.done else {
                panic!("expected Done::Aead");
            };
            assert_eq!(pt_buf.as_slice(), plain.as_slice());

            // Open (tampered tag -> InvalidData, NoEffect, dst wiped & empty)
            ct_bytes[0] ^= 0x01;
            let mut poisoned_dst = IoBuf::try_heap(payload_len).expect("heap");
            poisoned_dst.fill_from(&vec![0xAA; payload_len]);
            let _t = engine
                .submit(SyscallOp::AeadOpen {
                    key: Arc::clone(&key),
                    nonce,
                    aad: aad.clone(),
                    src: filled(&ct_bytes),
                    dst: poisoned_dst,
                })
                .expect("tampered open submit");
            let failed = only(engine);
            core::assert_matches!(
                failed.outcome,
                TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                    if error.kind() == ErrorKind::InvalidData
            );
            let Done::Aead { dst: wiped, .. } = failed.done else {
                panic!("expected Done::Aead");
            };
            assert!(wiped.is_empty());

            // Rejected before side effects when dst is too small.
            let rej = engine
                .submit(SyscallOp::AeadSeal {
                    key: Arc::clone(&key),
                    nonce,
                    aad,
                    src: filled(&plain),
                    dst: IoBuf::try_heap(payload_len).expect("heap"),
                })
                .expect_err("short dst rejected");
            assert_eq!(rej.error.kind(), ErrorKind::InvalidInput);
        }

        // SHA-256 / 384 / 512 across inline and offloaded payload sizes.
        for (alg, data) in [
            (HashAlgorithm::Sha256, b"abc".as_slice()),
            (HashAlgorithm::Sha384, &[0x5A_u8; 2048][..]),
            (HashAlgorithm::Sha512, &[0xA5_u8; 4096][..]),
        ] {
            let expected = crate::crypto::hash(alg, data);
            let _t = engine
                .submit(SyscallOp::Hash { algorithm: alg, buf: filled(data) })
                .expect("hash submit");
            let done = only(engine);
            assert_eq!(
                done.outcome,
                TerminalOutcome::Completed(u32::try_from(data.len()).expect("u32"))
            );
            let Done::Hash { buf, digest } = done.done else {
                panic!("expected Done::Hash");
            };
            assert_eq!(buf.as_slice(), data);
            assert_eq!(digest, Some(expected));
        }
    });
}

#[test]
#[cfg_attr(
    all(target_os = "macos", not(darwin_msg_nosignal)),
    ignore = "sockets send from deployment target 11 on"
)]
fn graph_tls_record_round_trip_buf_and_handoff() {
    each_tls(&POLLERS, |engine| {
        let (client_std, server_std) = tcp_pair();
        let client = engine
            .register_as::<crate::resource::Sequential>(OwnedFd::from(client_std))
            .expect("client");
        let server = engine
            .register_as::<crate::resource::Sequential>(OwnedFd::from(server_std))
            .expect("server");
        assert_eq!(engine.descriptor_tls(client).expect("tls"), KernelTls::Off);
        assert_eq!(engine.descriptor_tls(server).expect("tls"), KernelTls::Off);

        let tx_cipher =
            Arc::new(TlsRecordCipher::new(test_traffic_key(AeadAlgorithm::Aes128Gcm, 0x21, None)));
        let rx_cipher =
            Arc::new(TlsRecordCipher::new(test_traffic_key(AeadAlgorithm::Aes128Gcm, 0x21, None)));

        // 1. Caller-owned buffer round-trip across content types.
        for (ct, payload) in [
            (TlsContentType::ApplicationData, b"hello over software tls 1.3".as_slice()),
            (TlsContentType::Handshake, b"handshake-fragment".as_slice()),
            (TlsContentType::Alert, &[0x01, 0x00][..]),
        ] {
            let wire_len = u32::try_from(payload.len() + TLS_RECORD_OVERHEAD).expect("u32");
            let graph = OpGraph::<Heap>::build(|g| {
                let enc = g
                    .tls_encrypt_buf(filled(payload), Arc::clone(&tx_cipher), ct, &[])
                    .map_err(|(e, _)| e)?;
                let send = g.send_sequential(client, enc, &[])?;
                let recv = g.recv_sequential(server, wire_len, &[send])?;
                let _dec = g
                    .tls_decrypt(
                        recv,
                        Arc::clone(&rx_cipher),
                        IoBuf::try_heap(payload.len() + 16).expect("heap"),
                        &[],
                    )
                    .map_err(|(e, _)| e)?;
                Ok::<_, Error>(())
            })
            .expect("tls graph");

            let tickets = engine.submit_graph(graph).expect("submit tls graph");
            let done = graph_done(engine, &tickets);
            assert_eq!(
                outcomes_of(&done),
                [
                    TerminalOutcome::Completed(wire_len),
                    TerminalOutcome::Completed(wire_len),
                    TerminalOutcome::Completed(wire_len),
                    TerminalOutcome::Completed(u32::try_from(payload.len()).expect("u32")),
                ]
            );
            core::assert_matches!(&done[0].done, Done::Buffer(b) if b.as_slice() == payload);
            core::assert_matches!(&done[1].done, Done::Handoff);
            core::assert_matches!(&done[2].done, Done::Handoff);
            core::assert_matches!(
                &done[3].done,
                Done::TlsRecord { buf, content_type }
                    if buf.as_slice() == payload && *content_type == Some(ct)
            );
        }

        // 2. File handoff route: read_seekable -> tls_encrypt_handoff -> send_sequential.
        let file_fd = scratch_file();
        let file_bytes = b"file payload encrypted in graph handoff";
        assert_eq!(rustix::io::pwrite(&file_fd, file_bytes, 0).expect("seed"), file_bytes.len());
        let file = engine.register_as::<Seekable>(file_fd).expect("file");
        let len_u32 = u32::try_from(file_bytes.len()).expect("u32");
        let wire_len = len_u32 + u32::try_from(TLS_RECORD_OVERHEAD).expect("u32");

        let handoff_graph = OpGraph::<Heap>::build(|g| {
            let rd = g.read_seekable(file, 0, len_u32, &[])?;
            let enc = g.tls_encrypt_handoff(
                rd,
                Arc::clone(&tx_cipher),
                TlsContentType::ApplicationData,
                &[],
            )?;
            let send = g.send_sequential(client, enc, &[])?;
            let recv = g.recv_sequential(server, wire_len, &[send])?;
            let _dec = g
                .tls_decrypt(
                    recv,
                    Arc::clone(&rx_cipher),
                    IoBuf::try_heap(file_bytes.len() + 16).expect("heap"),
                    &[],
                )
                .map_err(|(e, _)| e)?;
            Ok::<_, Error>(())
        })
        .expect("handoff graph");

        let tickets = engine.submit_graph(handoff_graph).expect("submit handoff");
        let done = graph_done(engine, &tickets);
        assert_eq!(
            outcomes_of(&done),
            [
                TerminalOutcome::Completed(len_u32),
                TerminalOutcome::Completed(wire_len),
                TerminalOutcome::Completed(wire_len),
                TerminalOutcome::Completed(wire_len),
                TerminalOutcome::Completed(len_u32),
            ]
        );
        core::assert_matches!(&done[1].done, Done::Handoff);
        core::assert_matches!(
            &done[4].done,
            Done::TlsRecord { buf, content_type: Some(TlsContentType::ApplicationData) }
                if buf.as_slice() == file_bytes
        );

        // 3. enable_ktls is refused with Busy while an operation is in flight.
        let pending = engine
            .submit(SyscallOp::Recv {
                target: server.into(),
                buf: IoBuf::try_heap(16).expect("heap"),
            })
            .expect("recv");
        let key = test_traffic_key(AeadAlgorithm::Aes128Gcm, 0x33, None);
        let err = engine.enable_ktls(server, TlsDirection::Rx, &key).expect_err("busy");
        assert_eq!(err.kind(), ErrorKind::Busy);
        let _canceling = engine.cancel(pending);
        let _ = only(engine);
    });
}

#[test]
#[cfg_attr(
    all(target_os = "macos", not(darwin_msg_nosignal)),
    ignore = "sockets send from deployment target 11 on"
)]
fn graph_tls_auth_failure_preserves_state_and_cancels_dependents() {
    each_tls(&POLLERS, |engine| {
        let (client_std, server_std) = tcp_pair();
        let client = engine
            .register_as::<crate::resource::Sequential>(OwnedFd::from(client_std))
            .expect("client");
        let server = engine
            .register_as::<crate::resource::Sequential>(OwnedFd::from(server_std))
            .expect("server");

        let tx_cipher =
            TlsRecordCipher::new(test_traffic_key(AeadAlgorithm::ChaCha20Poly1305, 0x55, None));
        let rx_cipher = Arc::new(TlsRecordCipher::new(test_traffic_key(
            AeadAlgorithm::ChaCha20Poly1305,
            0x55,
            None,
        )));

        let msg = b"authentic record zero";
        let mut wire = vec![0_u8; msg.len() + TLS_RECORD_OVERHEAD];
        let wire_len =
            tx_cipher.seal_record(TlsContentType::ApplicationData, msg, &mut wire).expect("seal");
        let mut tampered = wire[..wire_len].to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x80;

        // Send tampered record first, then run recv -> tls_decrypt -> sentinel timeout.
        let _s = engine
            .submit(SyscallOp::Send { target: client.into(), buf: filled(&tampered) })
            .expect("send tampered");
        assert_eq!(
            only(engine).outcome,
            TerminalOutcome::Completed(u32::try_from(wire_len).expect("u32"))
        );

        let bad_graph = OpGraph::<Heap>::build(|g| {
            let recv = g.recv_sequential(server, u32::try_from(wire_len).expect("u32"), &[])?;
            let dec = g
                .tls_decrypt(
                    recv,
                    Arc::clone(&rx_cipher),
                    IoBuf::try_heap(msg.len() + 16).expect("heap"),
                    &[],
                )
                .map_err(|(e, _)| e)?;
            let _after = g
                .add(SyscallOp::Timeout { duration: Duration::ZERO }, &[dec])
                .map_err(|r| r.error)?;
            Ok::<_, Error>(())
        })
        .expect("bad graph");
        let tickets = engine.submit_graph(bad_graph).expect("submit bad");
        let done = graph_done(engine, &tickets);
        assert_eq!(
            done[0].outcome,
            TerminalOutcome::Completed(u32::try_from(wire_len).expect("u32"))
        );
        core::assert_matches!(
            done[1].outcome,
            TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                if error.kind() == ErrorKind::InvalidData
        );
        core::assert_matches!(
            &done[1].done,
            Done::TlsRecord { buf, content_type: None } if buf.is_empty()
        );
        assert_eq!(done[2].outcome, SKIPPED);

        // RX sequence number did NOT advance: valid record 0 must now decrypt cleanly.
        assert_eq!(rx_cipher.next_sequence(), 0);
        let _s = engine
            .submit(SyscallOp::Send { target: client.into(), buf: filled(&wire[..wire_len]) })
            .expect("send valid");
        assert_eq!(
            only(engine).outcome,
            TerminalOutcome::Completed(u32::try_from(wire_len).expect("u32"))
        );
        let good_graph = OpGraph::<Heap>::build(|g| {
            let recv = g.recv_sequential(server, u32::try_from(wire_len).expect("u32"), &[])?;
            let _dec = g
                .tls_decrypt(
                    recv,
                    Arc::clone(&rx_cipher),
                    IoBuf::try_heap(msg.len() + 16).expect("heap"),
                    &[],
                )
                .map_err(|(e, _)| e)?;
            Ok::<_, Error>(())
        })
        .expect("good graph");
        let tickets = engine.submit_graph(good_graph).expect("submit good");
        let done = graph_done(engine, &tickets);
        assert_eq!(
            done[1].outcome,
            TerminalOutcome::Completed(u32::try_from(msg.len()).expect("u32"))
        );
        core::assert_matches!(
            &done[1].done,
            Done::TlsRecord { buf, content_type: Some(TlsContentType::ApplicationData) }
                if buf.as_slice() == msg
        );
        assert_eq!(rx_cipher.next_sequence(), 1);
    });
}

#[test]
#[cfg_attr(
    all(target_os = "macos", not(darwin_msg_nosignal)),
    ignore = "sockets send from deployment target 11 on"
)]
fn graph_tls_partial_io_truncation_and_close_cancel_ordering() {
    each_tls(&POLLERS, |engine| {
        // 1. Truncated wire record on RX fails without advancing sequence and skips dependents.
        let (client_std, server_std) = tcp_pair();
        let client = engine
            .register_as::<crate::resource::Sequential>(OwnedFd::from(client_std))
            .expect("client");
        let server = engine
            .register_as::<crate::resource::Sequential>(OwnedFd::from(server_std))
            .expect("server");

        let tx_cipher =
            TlsRecordCipher::new(test_traffic_key(AeadAlgorithm::Aes128Gcm, 0x71, None));
        let rx_cipher =
            Arc::new(TlsRecordCipher::new(test_traffic_key(AeadAlgorithm::Aes128Gcm, 0x71, None)));
        let msg = b"complete 40-byte payload for truncation!";
        let mut wire = vec![0_u8; msg.len() + TLS_RECORD_OVERHEAD];
        let wire_len =
            tx_cipher.seal_record(TlsContentType::ApplicationData, msg, &mut wire).expect("seal");
        let truncated = &wire[..12];

        let _s = engine
            .submit(SyscallOp::Send { target: client.into(), buf: filled(truncated) })
            .expect("send truncated");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(12));

        let trunc_graph = OpGraph::<Heap>::build(|g| {
            let recv = g.recv_sequential(server, u32::try_from(wire_len).expect("u32"), &[])?;
            let dec = g
                .tls_decrypt(
                    recv,
                    Arc::clone(&rx_cipher),
                    IoBuf::try_heap(msg.len() + 16).expect("heap"),
                    &[],
                )
                .map_err(|(e, _)| e)?;
            let _after = g
                .add(SyscallOp::Timeout { duration: Duration::ZERO }, &[dec])
                .map_err(|r| r.error)?;
            Ok::<_, Error>(())
        })
        .expect("trunc graph");
        let tickets = engine.submit_graph(trunc_graph).expect("submit trunc");
        let done = graph_done(engine, &tickets);
        assert_eq!(done[0].outcome, TerminalOutcome::Completed(12));
        core::assert_matches!(
            done[1].outcome,
            TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                if error.kind() == ErrorKind::InvalidInput
        );
        assert_eq!(done[2].outcome, SKIPPED);
        assert_eq!(rx_cipher.next_sequence(), 0);

        // 2. Cancel ordering: cancelling recv_sequential cancels tls_decrypt and Close,
        //    returning Close's descriptor still open.
        let keep_open = scratch_file();
        let cancel_graph = OpGraph::<Heap>::build(|g| {
            let recv = g.recv_sequential(server, 64, &[])?;
            let dec = g
                .tls_decrypt(recv, Arc::clone(&rx_cipher), IoBuf::try_heap(64).expect("heap"), &[])
                .map_err(|(e, _)| e)?;
            let _close =
                g.add(SyscallOp::Close { descriptor: keep_open }, &[dec]).map_err(|r| r.error)?;
            Ok::<_, Error>(())
        })
        .expect("cancel graph");
        let mut tickets = engine.submit_graph(cancel_graph).expect("submit cancel");
        let root = tickets.remove(0);
        let root_cookie = root.cookie();
        let _canceling = engine.cancel(root);
        let mut by_cookie = Vec::new();
        while let Some(c) = engine.wait().expect("wait") {
            by_cookie.push(c);
        }
        assert_eq!(by_cookie.len(), 3);
        let root_done = by_cookie.iter().find(|c| c.cookie == root_cookie).expect("root");
        assert_eq!(root_done.outcome, SKIPPED);
        let dec_done = by_cookie.iter().find(|c| c.cookie == tickets[0].cookie()).expect("dec");
        assert_eq!(dec_done.outcome, SKIPPED);
        core::assert_matches!(&dec_done.done, Done::TlsRecord { buf, content_type: None } if buf.is_empty());
        let close_done =
            by_cookie.into_iter().find(|c| c.cookie == tickets[1].cookie()).expect("close");
        assert_eq!(close_done.outcome, SKIPPED);
        let Done::Close(Some(still_open)) = close_done.done else {
            panic!("Close must return descriptor intact when cancelled");
        };
        assert!(rustix::fs::fstat(&still_open).is_ok(), "descriptor stayed open");

        // 3. Record limit exhaustion refuses encryption before sending or closing.
        let limited = Arc::new(TlsRecordCipher::new(test_traffic_key(
            AeadAlgorithm::Aes128Gcm,
            0x91,
            Some(1),
        )));
        let mut scratch_out = [0_u8; 64];
        let _ = limited
            .seal_record(TlsContentType::ApplicationData, b"one", &mut scratch_out)
            .expect("first record allowed");
        assert_eq!(limited.remaining_records(), 0);
        let keep_open2 = scratch_file();
        let limit_graph = OpGraph::<Heap>::build(|g| {
            let enc = g
                .tls_encrypt_buf(
                    filled(b"second"),
                    Arc::clone(&limited),
                    TlsContentType::ApplicationData,
                    &[],
                )
                .map_err(|(e, _)| e)?;
            let send = g.send_sequential(client, enc, &[])?;
            let _close =
                g.add(SyscallOp::Close { descriptor: keep_open2 }, &[send]).map_err(|r| r.error)?;
            Ok::<_, Error>(())
        })
        .expect("limit graph");
        let tickets = engine.submit_graph(limit_graph).expect("submit limit");
        let done = graph_done(engine, &tickets);
        core::assert_matches!(
            done[0].outcome,
            TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                if error.kind() == ErrorKind::LimitReached
        );
        core::assert_matches!(&done[0].done, Done::Buffer(b) if b.as_slice() == b"second");
        assert_eq!(done[1].outcome, SKIPPED);
        assert_eq!(done[2].outcome, SKIPPED);
        core::assert_matches!(&done[2].done, Done::Close(Some(_)));

        // 4. Close ordering on success: encrypt -> send -> Close closes descriptor after send.
        let to_close = scratch_file();
        let ok_cipher =
            Arc::new(TlsRecordCipher::new(test_traffic_key(AeadAlgorithm::Aes128Gcm, 0x92, None)));
        let close_ok_graph = OpGraph::<Heap>::build(|g| {
            let enc = g
                .tls_encrypt_buf(filled(b"bye"), Arc::clone(&ok_cipher), TlsContentType::Alert, &[])
                .map_err(|(e, _)| e)?;
            let send = g.send_sequential(client, enc, &[])?;
            let _close =
                g.add(SyscallOp::Close { descriptor: to_close }, &[send]).map_err(|r| r.error)?;
            Ok::<_, Error>(())
        })
        .expect("close ok graph");
        let tickets = engine.submit_graph(close_ok_graph).expect("submit close ok");
        let done = graph_done(engine, &tickets);
        assert_eq!(
            outcomes_of(&done),
            [
                TerminalOutcome::Completed(u32::try_from(3 + TLS_RECORD_OVERHEAD).expect("u32")),
                TerminalOutcome::Completed(u32::try_from(3 + TLS_RECORD_OVERHEAD).expect("u32")),
                TerminalOutcome::Completed(0),
            ]
        );
        core::assert_matches!(&done[2].done, Done::Close(None));

        // 5. Partial TX send: a short TLS record write cancels dependent nodes.
        //    Linux pipes track capacity in page-sized slots, so drain one full
        //    page to make the write end writable with space strictly below the
        //    record length.
        let (pipe_r, pipe_w) = std::io::pipe().expect("pipe");
        let flags = rustix::fs::fcntl_getfl(&pipe_w).expect("getfl");
        rustix::fs::fcntl_setfl(&pipe_w, flags | rustix::fs::OFlags::NONBLOCK).expect("nonblock");
        let page = crate::sys::os::page_size();
        let filler = vec![0xCC_u8; page];
        while rustix::io::write(&pipe_w, &filler).is_ok() {}
        let mut drain = vec![0_u8; page];
        let freed = rustix::io::read(&pipe_r, &mut drain).expect("drain");
        assert_eq!(freed, page);
        let pipe_reg = engine
            .register_as::<crate::resource::Sequential>(OwnedFd::from(pipe_w))
            .expect("pipe reg");
        let payload = vec![0x33_u8; (page.saturating_mul(2)).min(TLS_MAX_PLAINTEXT_LEN)];
        let expected_wire = u32::try_from(payload.len() + TLS_RECORD_OVERHEAD).expect("u32");
        let short_cipher =
            Arc::new(TlsRecordCipher::new(test_traffic_key(AeadAlgorithm::Aes128Gcm, 0x93, None)));
        let keep_open3 = scratch_file();
        let short_graph = OpGraph::<Heap>::build(|g| {
            let enc = g
                .tls_encrypt_buf(
                    filled(&payload),
                    Arc::clone(&short_cipher),
                    TlsContentType::ApplicationData,
                    &[],
                )
                .map_err(|(e, _)| e)?;
            let send = g.send_sequential(pipe_reg, enc, &[])?;
            let _close =
                g.add(SyscallOp::Close { descriptor: keep_open3 }, &[send]).map_err(|r| r.error)?;
            Ok::<_, Error>(())
        })
        .expect("short graph");
        let tickets = engine.submit_graph(short_graph).expect("submit short");
        let done = graph_done(engine, &tickets);
        assert_eq!(done[0].outcome, TerminalOutcome::Completed(expected_wire));
        core::assert_matches!(
            done[1].outcome,
            TerminalOutcome::Completed(sent) if sent > 0 && sent < expected_wire
        );
        assert_eq!(done[2].outcome, SKIPPED);
        core::assert_matches!(&done[2].done, Done::Close(Some(_)));
        drop(pipe_r);
    });
}

#[test]
#[cfg_attr(
    all(target_os = "macos", not(darwin_msg_nosignal)),
    ignore = "sockets send from deployment target 11 on"
)]
fn ktls_independent_directional_fallback_and_offload() {
    each_tls(&POLLERS, |engine| {
        let (client_std, server_std) = tcp_pair();
        let client = engine
            .register_as::<crate::resource::Sequential>(OwnedFd::from(client_std))
            .expect("client");
        let server = engine
            .register_as::<crate::resource::Sequential>(OwnedFd::from(server_std))
            .expect("server");

        let client_tx_key = test_traffic_key(AeadAlgorithm::Aes128Gcm, 0x44, None);
        let server_rx_key = test_traffic_key(AeadAlgorithm::Aes128Gcm, 0x44, None);

        let tx_installed = engine.enable_ktls(client, TlsDirection::Tx, &client_tx_key);
        let rx_installed = engine.enable_ktls(server, TlsDirection::Rx, &server_rx_key);

        if !engine.hardware_caps().contains(HardwareCaps::KTLS) {
            assert!(tx_installed.is_err(), "without kTLS ULP, enable_ktls(Tx) must fail");
            assert!(rx_installed.is_err(), "without kTLS ULP, enable_ktls(Rx) must fail");
            assert_eq!(engine.descriptor_tls(client).expect("tls"), KernelTls::Off);
            assert_eq!(engine.descriptor_tls(server).expect("tls"), KernelTls::Off);
            // Fallback graph still completes cleanly in software.
            let sw_tx = Arc::new(TlsRecordCipher::new(test_traffic_key(
                AeadAlgorithm::Aes128Gcm,
                0x44,
                None,
            )));
            let sw_rx = Arc::new(TlsRecordCipher::new(test_traffic_key(
                AeadAlgorithm::Aes128Gcm,
                0x44,
                None,
            )));
            let payload = b"software fallback when ktls absent";
            let wire_len = u32::try_from(payload.len() + TLS_RECORD_OVERHEAD).expect("u32");
            let graph = OpGraph::<Heap>::build(|g| {
                let enc = g
                    .tls_encrypt_buf(
                        filled(payload),
                        Arc::clone(&sw_tx),
                        TlsContentType::ApplicationData,
                        &[],
                    )
                    .map_err(|(e, _)| e)?;
                let send = g.send_sequential(client, enc, &[])?;
                let recv = g.recv_sequential(server, wire_len, &[send])?;
                let _dec = g
                    .tls_decrypt(recv, Arc::clone(&sw_rx), IoBuf::try_heap(64).expect("heap"), &[])
                    .map_err(|(e, _)| e)?;
                Ok::<_, Error>(())
            })
            .expect("fallback graph");
            let tickets = engine.submit_graph(graph).expect("submit fallback");
            let done = graph_done(engine, &tickets);
            core::assert_matches!(
                &done[3].done,
                Done::TlsRecord { buf, content_type: Some(TlsContentType::ApplicationData) }
                    if buf.as_slice() == payload
            );
            return;
        }

        // Kernel kTLS is loaded: test independent TX-only, RX-only, and TX+RX.
        assert_eq!(tx_installed.expect("ktls tx"), KernelTls::Tx);
        assert_eq!(rx_installed.expect("ktls rx"), KernelTls::Rx);
        assert_eq!(engine.descriptor_tls(client).expect("client tls"), KernelTls::Tx);
        assert_eq!(engine.descriptor_tls(server).expect("server tls"), KernelTls::Rx);

        // Unused software ciphers (with distinct keys!) prove the kernel performed
        // both TX encryption and RX decryption: software ciphers would fail auth.
        let dummy_tx =
            Arc::new(TlsRecordCipher::new(test_traffic_key(AeadAlgorithm::Aes128Gcm, 0xEE, None)));
        let dummy_rx =
            Arc::new(TlsRecordCipher::new(test_traffic_key(AeadAlgorithm::Aes128Gcm, 0xDD, None)));
        for (ct, payload) in [
            (TlsContentType::ApplicationData, b"ktls application payload".as_slice()),
            (TlsContentType::Handshake, b"ktls handshake message".as_slice()),
        ] {
            let len_u32 = u32::try_from(payload.len()).expect("u32");
            let graph = OpGraph::<Heap>::build(|g| {
                let enc = g
                    .tls_encrypt_buf(filled(payload), Arc::clone(&dummy_tx), ct, &[])
                    .map_err(|(e, _)| e)?;
                let send = g.send_sequential(client, enc, &[])?;
                let recv = g.recv_sequential(server, len_u32 + 64, &[send])?;
                let _dec = g
                    .tls_decrypt(
                        recv,
                        Arc::clone(&dummy_rx),
                        IoBuf::try_heap(128).expect("heap"),
                        &[],
                    )
                    .map_err(|(e, _)| e)?;
                Ok::<_, Error>(())
            })
            .expect("ktls graph");
            let tickets = engine.submit_graph(graph).expect("submit ktls");
            let done = graph_done(engine, &tickets);
            assert_eq!(done[0].outcome, TerminalOutcome::Completed(len_u32));
            assert_eq!(done[1].outcome, TerminalOutcome::Completed(len_u32));
            assert_eq!(done[2].outcome, TerminalOutcome::Completed(len_u32));
            assert_eq!(done[3].outcome, TerminalOutcome::Completed(len_u32));
            core::assert_matches!(&done[0].done, Done::Buffer(b) if b.as_slice() == payload);
            core::assert_matches!(&done[1].done, Done::Handoff);
            core::assert_matches!(&done[2].done, Done::Handoff);
            core::assert_matches!(
                &done[3].done,
                Done::TlsRecord { buf, content_type }
                    if buf.as_slice() == payload && *content_type == Some(ct)
            );
        }
        assert_eq!(dummy_tx.next_sequence(), 0, "kTLS TX bypassed software cipher");
        assert_eq!(dummy_rx.next_sequence(), 0, "kTLS RX bypassed software cipher");

        // Independent directional fallback on the reverse direction (server->client):
        // client has Tx-only (no Rx), server has Rx-only (no Tx), so server->client
        // runs purely in software on the exact same descriptors!
        let s2c_tx =
            Arc::new(TlsRecordCipher::new(test_traffic_key(AeadAlgorithm::Aes128Gcm, 0x66, None)));
        let s2c_rx =
            Arc::new(TlsRecordCipher::new(test_traffic_key(AeadAlgorithm::Aes128Gcm, 0x66, None)));
        let rev_payload = b"reverse direction stays software";
        let rev_wire = u32::try_from(rev_payload.len() + TLS_RECORD_OVERHEAD).expect("u32");
        let rev_graph = OpGraph::<Heap>::build(|g| {
            let enc = g
                .tls_encrypt_buf(
                    filled(rev_payload),
                    Arc::clone(&s2c_tx),
                    TlsContentType::ApplicationData,
                    &[],
                )
                .map_err(|(e, _)| e)?;
            let send = g.send_sequential(server, enc, &[])?;
            let recv = g.recv_sequential(client, rev_wire, &[send])?;
            let _dec = g
                .tls_decrypt(recv, Arc::clone(&s2c_rx), IoBuf::try_heap(128).expect("heap"), &[])
                .map_err(|(e, _)| e)?;
            Ok::<_, Error>(())
        })
        .expect("reverse graph");
        let tickets = engine.submit_graph(rev_graph).expect("submit reverse");
        let done = graph_done(engine, &tickets);
        core::assert_matches!(
            &done[3].done,
            Done::TlsRecord { buf, content_type: Some(TlsContentType::ApplicationData) }
                if buf.as_slice() == rev_payload
        );
        assert_eq!(s2c_tx.next_sequence(), 1);
        assert_eq!(s2c_rx.next_sequence(), 1);
    });
}

/// Live-kernel kTLS test covering all three TLS 1.3 ciphers (`Aes128Gcm`,
/// `Aes256Gcm`, `ChaCha20Poly1305`), `KernelTls::TxRx` bidirectional offload,
/// wire interoperability between Charon software records and Linux/FreeBSD
/// kTLS, and kernel RX `EBADMSG` authentication failure wiping caller output.
///
/// Skips automatically when `HardwareCaps::KTLS` is absent on the host.
#[test]
fn ktls_all_ciphers_interop_and_rx_auth_failure() {
    use crate::resource::Sequential;

    each(&POLLERS, |engine| {
        if !engine.hardware_caps().contains(HardwareCaps::KTLS) {
            return;
        }
        // 1. All 3 ciphers with bidirectional TxRx kTLS and sw<->ktls interop.
        for (idx, alg) in
            [AeadAlgorithm::Aes128Gcm, AeadAlgorithm::Aes256Gcm, AeadAlgorithm::ChaCha20Poly1305]
                .into_iter()
                .enumerate()
        {
            let key_byte = 0x70_u8.wrapping_add(u8::try_from(idx).expect("u8"));
            let (c_sock, s_sock) = tcp_pair();
            let client = engine.register_as::<Sequential>(c_sock).expect("reg client");
            let server = engine.register_as::<Sequential>(s_sock).expect("reg server");

            // Client uses kTLS TX+RX; server uses kTLS RX + software TX, testing
            // both ktls->ktls (c->s) and software->ktls (s->c) wire interop.
            let c2s_key = test_traffic_key(alg, key_byte, None);
            let s2c_key = test_traffic_key(alg, key_byte.wrapping_add(0x10), None);
            assert_eq!(
                engine.enable_ktls(client, TlsDirection::Tx, &c2s_key).expect("c tx"),
                KernelTls::Tx
            );
            assert_eq!(
                engine.enable_ktls(client, TlsDirection::Rx, &s2c_key).expect("c rx"),
                KernelTls::TxRx
            );
            assert_eq!(
                engine.enable_ktls(server, TlsDirection::Rx, &c2s_key).expect("s rx"),
                KernelTls::Rx
            );

            // kTLS TX (client) -> kTLS RX (server)
            let dummy = Arc::new(TlsRecordCipher::new(test_traffic_key(alg, 0xFF, None)));
            let msg = b"cipher-check-ktls-to-ktls";
            let msg_len = u32::try_from(msg.len()).expect("u32");
            let graph = OpGraph::<Heap>::build(|g| {
                let enc = g
                    .tls_encrypt_buf(
                        filled(msg),
                        Arc::clone(&dummy),
                        TlsContentType::ApplicationData,
                        &[],
                    )
                    .map_err(|(e, _)| e)?;
                let send = g.send_sequential(client, enc, &[])?;
                let recv = g.recv_sequential(server, msg_len + 64, &[send])?;
                let _dec = g
                    .tls_decrypt(recv, Arc::clone(&dummy), IoBuf::try_heap(128).expect("heap"), &[])
                    .map_err(|(e, _)| e)?;
                Ok::<_, Error>(())
            })
            .expect("ktls->ktls graph");
            let tickets = engine.submit_graph(graph).expect("submit ktls->ktls");
            let done = graph_done(engine, &tickets);
            core::assert_matches!(
                &done[3].done,
                Done::TlsRecord { buf, content_type: Some(TlsContentType::ApplicationData) }
                    if buf.as_slice() == msg
            );

            // Software TX (server) -> kTLS RX (client) wire interoperability
            let sw_tx = Arc::new(TlsRecordCipher::new(s2c_key));
            let sw_msg = b"software-record-decrypted-by-kernel-ktls";
            let sw_len = u32::try_from(sw_msg.len()).expect("u32");
            let interop_graph = OpGraph::<Heap>::build(|g| {
                let enc = g
                    .tls_encrypt_buf(
                        filled(sw_msg),
                        Arc::clone(&sw_tx),
                        TlsContentType::Handshake,
                        &[],
                    )
                    .map_err(|(e, _)| e)?;
                let send = g.send_sequential(server, enc, &[])?;
                let recv = g.recv_sequential(client, sw_len + 64, &[send])?;
                let _dec = g
                    .tls_decrypt(recv, Arc::clone(&dummy), IoBuf::try_heap(128).expect("heap"), &[])
                    .map_err(|(e, _)| e)?;
                Ok::<_, Error>(())
            })
            .expect("sw->ktls graph");
            let tickets = engine.submit_graph(interop_graph).expect("submit sw->ktls");
            let done = graph_done(engine, &tickets);
            core::assert_matches!(
                &done[3].done,
                Done::TlsRecord { buf, content_type: Some(TlsContentType::Handshake) }
                    if buf.as_slice() == sw_msg
            );
            assert_eq!(sw_tx.next_sequence(), 1);

            engine.unregister(server).expect("unreg server");
            engine.unregister(client).expect("unreg client");
        }

        // 2. Kernel RX authentication failure (EBADMSG -> InvalidData, wiped output).
        let (c_sock, s_sock) = tcp_pair();
        let client = engine.register_as::<Sequential>(c_sock).expect("reg client");
        let server = engine.register_as::<Sequential>(s_sock).expect("reg server");
        let key = test_traffic_key(AeadAlgorithm::Aes128Gcm, 0x91, None);
        assert_eq!(
            engine.enable_ktls(server, TlsDirection::Rx, &key).expect("s rx"),
            KernelTls::Rx
        );

        let sw_tx = TlsRecordCipher::new(key);
        let mut bad_wire = vec![0_u8; 64];
        let wire_len = sw_tx
            .seal_record(TlsContentType::ApplicationData, b"tampered-by-peer", &mut bad_wire)
            .expect("seal");
        bad_wire.truncate(wire_len);
        // Flip last byte of the AEAD authentication tag.
        *bad_wire.last_mut().expect("non-empty") ^= 0x01;

        let dummy_rx =
            Arc::new(TlsRecordCipher::new(test_traffic_key(AeadAlgorithm::Aes128Gcm, 0xEE, None)));
        let mut prefilled = IoBuf::try_heap(64).expect("heap");
        prefilled.fill_from(&[0xA5_u8; 64]);
        let bad_graph = OpGraph::<Heap>::build(|g| {
            let send = g
                .add(SyscallOp::Send { target: client.into(), buf: filled(&bad_wire) }, &[])
                .map_err(|r| r.error)?;
            let recv = g.recv_sequential(server, 64, &[send])?;
            let _dec =
                g.tls_decrypt(recv, Arc::clone(&dummy_rx), prefilled, &[]).map_err(|(e, _)| e)?;
            Ok::<_, Error>(())
        })
        .expect("bad ktls rx graph");
        let tickets = engine.submit_graph(bad_graph).expect("submit bad ktls rx");
        let done = graph_done(engine, &tickets);
        core::assert_matches!(
            done[2].outcome,
            TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                if error.kind() == ErrorKind::InvalidData
        );
        core::assert_matches!(
            &done[2].done,
            Done::TlsRecord { buf, content_type: None } if buf.is_empty()
        );

        engine.unregister(server).expect("unreg server");
        engine.unregister(client).expect("unreg client");
    });
}

/// Representative release-mode workload measurement comparing single-threaded
/// inline execution against `CpuBound` (`rayon` dispatch) and `BlockingPool`
/// across payload sizes for AEAD seal and SHA-256. Run with:
/// `cargo test --release --lib --features crypto,rayon -- --ignored --nocapture measure_crypto_dispatch_thresholds`
#[test]
#[ignore = "manual benchmark for tuning INLINE_CRYPTO_MAX"]
#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    clippy::print_stderr,
    reason = "human-readable microsecond table output in manual benchmark"
)]
fn measure_crypto_dispatch_thresholds() {
    use crate::cpu::{INLINE_AEAD_MAX, INLINE_HASH_MAX};

    let sizes = [64_usize, 256, 1024, 2048, 4096, 8192, 16_384, 65_536];
    let batch = 16_usize;
    let rounds = 64_usize;
    let aad = AeadAad::from_slice(b"bench-aad").expect("aad");
    let nonce = [0x33_u8; 12];

    eprintln!(
        "Current INLINE_AEAD_MAX = {INLINE_AEAD_MAX}, INLINE_HASH_MAX = {INLINE_HASH_MAX} bytes; batch = {batch}, rounds = {rounds}"
    );
    eprintln!(
        "{:<18} {:>7} | {:>12} {:>12} {:>12} {:>12}",
        "workload", "bytes", "Direct1T(us)", "Inline(us)", "CpuBound(us)", "Pool(us)"
    );

    let key128 = Arc::new(AeadKey::from_slice(AeadAlgorithm::Aes128Gcm, &[0x11; 16]).expect("k"));
    let key256 = Arc::new(AeadKey::from_slice(AeadAlgorithm::Aes256Gcm, &[0x22; 32]).expect("k"));
    let keycha =
        Arc::new(AeadKey::from_slice(AeadAlgorithm::ChaCha20Poly1305, &[0x33; 32]).expect("k"));

    let time_direct = |kind: u8, size: usize| -> f64 {
        let payload = vec![0xAB_u8; size];
        let mut dst = vec![0_u8; size + AEAD_TAG_LEN];
        let start = Instant::now();
        for _ in 0..(rounds * batch) {
            match kind {
                0 => {
                    let _ = crate::crypto::aead_seal(
                        &key128,
                        &nonce,
                        aad.as_bytes(),
                        &payload,
                        &mut dst,
                    )
                    .expect("seal");
                }
                1 => {
                    let _ = crate::crypto::aead_seal(
                        &key256,
                        &nonce,
                        aad.as_bytes(),
                        &payload,
                        &mut dst,
                    )
                    .expect("seal");
                }
                2 => {
                    let _ = crate::crypto::aead_seal(
                        &keycha,
                        &nonce,
                        aad.as_bytes(),
                        &payload,
                        &mut dst,
                    )
                    .expect("seal");
                }
                _ => {
                    let _ =
                        core::hint::black_box(crate::crypto::hash(HashAlgorithm::Sha256, &payload));
                }
            }
        }
        (start.elapsed().as_nanos() as f64) / (rounds as f64) / 1000.0
    };

    let time_backend = |backends: BackendMask, kind: u8, size: usize| -> Option<f64> {
        let cfg = Config::default().with_capacity(64).with_workers(4).with_backends(backends);
        let mut elapsed_ns = 0_u128;
        let mut supported = true;
        let payload = vec![0xAB_u8; size];

        Engine::<Heap>::scope(&PCB, &cfg, |engine| {
            let make_op = || match kind {
                0 => SyscallOp::AeadSeal {
                    key: Arc::clone(&key128),
                    nonce: nonce.into(),
                    aad: aad.clone(),
                    src: filled(&payload),
                    dst: IoBuf::try_heap(size + AEAD_TAG_LEN).expect("heap"),
                },
                1 => SyscallOp::AeadSeal {
                    key: Arc::clone(&key256),
                    nonce: nonce.into(),
                    aad: aad.clone(),
                    src: filled(&payload),
                    dst: IoBuf::try_heap(size + AEAD_TAG_LEN).expect("heap"),
                },
                2 => SyscallOp::AeadSeal {
                    key: Arc::clone(&keycha),
                    nonce: nonce.into(),
                    aad: aad.clone(),
                    src: filled(&payload),
                    dst: IoBuf::try_heap(size + AEAD_TAG_LEN).expect("heap"),
                },
                _ => SyscallOp::Hash { algorithm: HashAlgorithm::Sha256, buf: filled(&payload) },
            };
            let Ok(_t) = engine.submit(make_op()) else {
                supported = false;
                return;
            };
            let _ = only(engine);

            let start = Instant::now();
            for _ in 0..rounds {
                for _ in 0..batch {
                    let _t = engine.submit(make_op()).expect("submit");
                }
                for _ in 0..batch {
                    let _ = only(engine);
                }
            }
            elapsed_ns = start.elapsed().as_nanos();
        })
        .expect("engine");
        supported.then_some((elapsed_ns as f64) / (rounds as f64) / 1000.0)
    };

    for (kind, name) in
        [(0, "aes128-gcm"), (1, "aes256-gcm"), (2, "chacha20-poly1305"), (3, "sha256")]
    {
        for &size in &sizes {
            let fmt =
                |v: Option<f64>| v.map_or_else(|| "declined".to_owned(), |x| format!("{x:9.1}"));
            let direct_us = time_direct(kind, size);
            let inline_us = time_backend(BackendMask::INLINE, kind, size);
            let cpu_us = if cfg!(feature = "rayon") {
                time_backend(BackendMask::CPU_BOUND, kind, size)
            } else {
                None
            };
            let pool_us = time_backend(BackendMask::BLOCKING_POOL, kind, size);
            eprintln!(
                "{name:<18} {size:>7} | {direct_us:>12.1} {:>12} {:>12} {:>12}",
                fmt(inline_us),
                fmt(cpu_us),
                fmt(pool_us)
            );
        }
    }
}
