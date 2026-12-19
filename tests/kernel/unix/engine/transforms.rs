//! Engine & `OpGraph` tests for compression, checksum, and buffer crypto ops.
#![cfg_attr(
    feature = "crypto",
    expect(clippy::similar_names, reason = "crypto tests use protocol-standard names")
)]
#![expect(clippy::too_many_lines, reason = "end-to-end transform and graph tests")]

use super::*;
use crate::buf::Heap;

fn scratch_fd_with(bytes: &[u8]) -> OwnedFd {
    let scratch = Scratch::new("transform-file");
    let path = scratch.path.join("data");
    std::fs::write(&path, bytes).expect("write scratch");
    std::fs::File::options().read(true).write(true).open(path).expect("open scratch").into()
}

fn transform_config(backends: BackendMask) -> Config {
    let mask = if cfg!(feature = "rayon") {
        backends | BackendMask::INLINE | BackendMask::CPU_BOUND
    } else {
        backends | BackendMask::INLINE
    };
    config(mask).with_capacity(32).with_handoff_buffers(16).with_handoff_buffer_size(32 * 1024)
}

fn each_transform_engine(test: impl Fn(&mut Engine<'_, Heap>)) {
    for &mask in &ALL {
        let cfg = transform_config(mask);
        Engine::scope(&PCB, &cfg, |engine| {
            test(engine);
        })
        .expect("engine");
    }
}

#[cfg(feature = "checksum")]
#[test]
fn inline_only_accepts_small_and_declines_oversize_without_drop() {
    use crate::checksum::ChecksumAlgorithm;

    let inline_cfg = config(BackendMask::INLINE).with_capacity(8);
    Engine::scope(&PCB, &inline_cfg, |engine| {
        let small = vec![0x77_u8; 512];
        let _t = engine
            .submit(SyscallOp::Checksum {
                algorithm: ChecksumAlgorithm::Crc32c,
                buf: filled(&small),
            })
            .expect("inline small accepted");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(512));

        let large = vec![0x77_u8; 32768];
        let rej = engine
            .submit(SyscallOp::Checksum {
                algorithm: ChecksumAlgorithm::Crc32c,
                buf: filled(&large),
            })
            .expect_err("oversize declined on inline-only engine");
        assert_eq!(rej.error.kind(), ErrorKind::Unsupported);
    })
    .expect("engine");
}

#[cfg(feature = "compression")]
#[test]
fn standalone_compression_and_bomb_rejection_across_backends() {
    use crate::compression::{CompressionAlgorithm, CompressionConfig, DecompressionConfig};

    each_transform_engine(|engine| {
        for (alg, payload_len) in [
            (CompressionAlgorithm::Zstd, 0_usize),
            (CompressionAlgorithm::Lz4Block, 512_usize),
            (CompressionAlgorithm::Deflate, 4096_usize),
            (CompressionAlgorithm::Brotli, 8192_usize),
        ] {
            let input: Vec<u8> = (0..payload_len)
                .map(|i| {
                    b"charon-transform-payload-"[i % 25]
                        ^ u8::try_from((i >> 4).wrapping_mul(37) & 0xff).expect("b")
                })
                .collect();
            let _t = engine
                .submit(SyscallOp::Compress {
                    config: CompressionConfig::new(alg),
                    src: filled(&input),
                    dst: IoBuf::try_heap(payload_len + 1024).expect("heap"),
                })
                .expect("compress submit");
            let comp_done = only(engine);
            let TerminalOutcome::Completed(clen) = comp_done.outcome else {
                panic!("expected compress completed, got {:?}", comp_done.outcome);
            };
            let Done::Transform { src, dst: comp_buf } = comp_done.done else {
                panic!("expected Done::Transform");
            };
            assert_eq!(src.as_slice(), input.as_slice());

            let comp_bytes = comp_buf.as_slice()[..usize::try_from(clen).expect("usize")].to_vec();
            let _t = engine
                .submit(SyscallOp::Decompress {
                    config: DecompressionConfig::new(alg),
                    src: filled(&comp_bytes),
                    dst: IoBuf::try_heap(payload_len.max(16) + 64).expect("heap"),
                })
                .expect("decompress submit");
            let dec_done = only(engine);
            assert_eq!(
                dec_done.outcome,
                TerminalOutcome::Completed(u32::try_from(payload_len).expect("u32"))
            );
            let Done::Transform { dst: dec_buf, .. } = dec_done.done else {
                panic!("expected Done::Transform");
            };
            assert_eq!(dec_buf.as_slice(), input.as_slice());
        }

        // Bomb cap returns LimitReached with buffer ownership intact.
        let compressible = [b'Z'; 4096];
        let _t = engine
            .submit(SyscallOp::Compress {
                config: CompressionConfig::new(CompressionAlgorithm::Gzip),
                src: filled(&compressible),
                dst: IoBuf::try_heap(4608).expect("heap"),
            })
            .expect("submit");
        let done = only(engine);
        let Done::Transform { dst: gzip_buf, .. } = done.done else {
            panic!("expected Done::Transform");
        };
        let mut poisoned_dst = IoBuf::try_heap(4096).expect("heap");
        poisoned_dst.fill_from(&[0x5A_u8; 4096]);
        let _t = engine
            .submit(SyscallOp::Decompress {
                config: DecompressionConfig::new(CompressionAlgorithm::Gzip)
                    .with_max_output_len(256)
                    .expect("cap"),
                src: filled(gzip_buf.as_slice()),
                dst: poisoned_dst,
            })
            .expect("bomb submit");
        let bomb_done = only(engine);
        core::assert_matches!(
            bomb_done.outcome,
            TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                if error.kind() == ErrorKind::LimitReached
        );
        let Done::Transform { dst: recovered, .. } = bomb_done.done else {
            panic!("expected Done::Transform");
        };
        assert!(recovered.is_empty());
    });
}

#[cfg(feature = "checksum")]
#[test]
fn standalone_checksum_and_capacity_exhaustion() {
    use crate::checksum::{ChecksumAlgorithm, checksum};

    each_transform_engine(|engine| {
        for (alg, payload_len) in [
            (ChecksumAlgorithm::Crc32, 0_usize),
            (ChecksumAlgorithm::Crc32c, 512_usize),
            (ChecksumAlgorithm::Adler32, 16384_usize),
            (ChecksumAlgorithm::XxHash64 { seed: 7 }, 32768_usize),
            (ChecksumAlgorithm::Xxh3_64 { seed: 99 }, 32768_usize),
        ] {
            let input: Vec<u8> =
                (0..payload_len).map(|i| u8::try_from(i % 251).expect("b")).collect();
            let expected = checksum(alg, &input);
            let _t = engine
                .submit(SyscallOp::Checksum { algorithm: alg, buf: filled(&input) })
                .expect("submit");
            let done = only(engine);
            assert_eq!(
                done.outcome,
                TerminalOutcome::Completed(u32::try_from(payload_len).expect("u32"))
            );
            let Done::Checksum { buf, checksum: got } = done.done else {
                panic!("expected Done::Checksum");
            };
            assert_eq!(buf.as_slice(), input.as_slice());
            assert_eq!(got, Some(expected));
        }
    });

    // Slot exhaustion returns Busy without dropping buffer ownership.
    let tiny_cfg = config(ALL[0]).with_capacity(1);
    Engine::scope(&PCB, &tiny_cfg, |engine| {
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let _inflight = engine.submit(read_op(reader.as_fd().into(), 8)).expect("slot 0 occupied");
        let err = engine
            .submit(SyscallOp::Checksum {
                algorithm: ChecksumAlgorithm::Crc32,
                buf: filled(b"busy-check"),
            })
            .expect_err("capacity full");
        assert_eq!(err.error.kind(), ErrorKind::Busy);
        let SyscallOp::Checksum { buf, .. } = err.op else {
            panic!("returned op mismatch");
        };
        assert_eq!(buf.as_slice(), b"busy-check");
    })
    .expect("engine");
}

#[cfg(feature = "crypto")]
#[test]
fn standalone_mac_kdf_sign_verify_kx_and_hpke_across_backends() {
    use crate::crypto::{
        AeadAad, HpkeInfo, HpkePrivateKey, HpkeSuite, KdfAlgorithm, KdfKey, KdfParams,
        KeyExchangeAlgorithm, KeyExchangeSecret, MacAlgorithm, MacKey, SignAlgorithm, SigningKey,
        ml_kem768_encapsulate,
    };
    use alloc::sync::Arc;

    each_transform_engine(|engine| {
        // MAC
        let mkey =
            Arc::new(MacKey::from_slice(MacAlgorithm::Blake3Keyed, &[0x11_u8; 32]).expect("mac"));
        let msg = vec![0x33_u8; 4096];
        let _t = engine
            .submit(SyscallOp::Mac {
                key: Arc::clone(&mkey),
                buf: filled(&msg),
                dst: IoBuf::try_heap(mkey.algorithm().tag_len()).expect("heap"),
            })
            .expect("mac submit");
        let mdone = only(engine);
        assert_eq!(mdone.outcome, TerminalOutcome::Completed(32));
        let Done::CryptoPair { src, dst } = mdone.done else {
            panic!("expected CryptoPair");
        };
        assert_eq!(src.as_slice(), msg.as_slice());
        crate::crypto::mac_verify(&mkey, &msg, dst.as_slice()).expect("tag matches");

        // KDF
        let kkey =
            Arc::new(KdfKey::from_slice(KdfAlgorithm::HkdfSha256, b"ikm-material").expect("kdf"));
        let params = KdfParams::new(b"salt", b"info", 48).expect("params");
        let _t = engine
            .submit(SyscallOp::Kdf { key: kkey, params, dst: IoBuf::try_heap(48).expect("heap") })
            .expect("kdf submit");
        let kdone = only(engine);
        assert_eq!(kdone.outcome, TerminalOutcome::Completed(48));
        let Done::Kdf { dst } = kdone.done else {
            panic!("expected Kdf");
        };
        assert_eq!(dst.len(), 48);

        // Sign + Verify + Verify failure
        let skey = Arc::new(SigningKey::ed25519_from_seed(&[0x44_u8; 32]));
        let vkey = Arc::new(skey.verifying_key().expect("vk"));
        let _t = engine
            .submit(SyscallOp::Sign {
                key: Arc::clone(&skey),
                src: filled(&msg),
                dst: IoBuf::try_heap(SignAlgorithm::Ed25519.max_signature_len()).expect("heap"),
            })
            .expect("sign submit");
        let sdone = only(engine);
        assert_eq!(sdone.outcome, TerminalOutcome::Completed(64));
        let Done::CryptoPair { dst: sig_buf, .. } = sdone.done else {
            panic!("expected CryptoPair");
        };
        let sig_bytes = sig_buf.as_slice().to_vec();

        let _t = engine
            .submit(SyscallOp::Verify {
                key: Arc::clone(&vkey),
                message: filled(&msg),
                signature: filled(&sig_bytes),
            })
            .expect("verify submit");
        let vdone = only(engine);
        assert_eq!(vdone.outcome, TerminalOutcome::Completed(0));
        let Done::Verify { message, signature } = vdone.done else {
            panic!("expected Verify");
        };
        assert_eq!(message.as_slice(), msg.as_slice());
        assert_eq!(signature.as_slice(), sig_bytes.as_slice());

        let mut bad_sig = sig_bytes;
        bad_sig[0] ^= 0x01;
        let _t = engine
            .submit(SyscallOp::Verify {
                key: vkey,
                message: filled(&msg),
                signature: filled(&bad_sig),
            })
            .expect("bad verify submit");
        let bad_vdone = only(engine);
        core::assert_matches!(
            bad_vdone.outcome,
            TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                if error.kind() == ErrorKind::InvalidData
        );

        // KeyExchange (ML-KEM-768)
        let kem_sk = Arc::new(
            KeyExchangeSecret::from_bytes(KeyExchangeAlgorithm::MlKem768, &[0x55_u8; 64])
                .expect("kem"),
        );
        let mut ek = vec![0_u8; KeyExchangeAlgorithm::MlKem768.public_len()];
        kem_sk.public_bytes(&mut ek).expect("ek");
        let mut ct = vec![0_u8; KeyExchangeAlgorithm::MlKem768.peer_input_len()];
        let mut expected_ss = [0_u8; 32];
        ml_kem768_encapsulate(&ek, &mut ct, &mut expected_ss).expect("encap");
        let _t = engine
            .submit(SyscallOp::KeyExchange {
                secret: kem_sk,
                peer: filled(&ct),
                dst: IoBuf::try_heap(32).expect("heap"),
            })
            .expect("kx submit");
        let kxdone = only(engine);
        assert_eq!(kxdone.outcome, TerminalOutcome::Completed(32));
        let Done::CryptoPair { dst: ss_buf, .. } = kxdone.done else {
            panic!("expected CryptoPair");
        };
        assert_eq!(ss_buf.as_slice(), &expected_ss[..]);

        // HPKE seal + open + tamper wipes destination
        let (hpke_sk, hpke_pk) =
            HpkePrivateKey::generate(HpkeSuite::X25519HkdfSha256ChaCha20Poly1305).expect("hpke");
        let hpke_sk = Arc::new(hpke_sk);
        let hpke_pk = Arc::new(hpke_pk);
        let info = HpkeInfo::from_slice(b"charon-engine-hpke").expect("info");
        let aad = AeadAad::from_slice(b"charon-aad").expect("aad");
        let plain = b"asymmetric sealed message over engine";
        let _t = engine
            .submit(SyscallOp::AsymmetricSeal {
                recipient: Arc::clone(&hpke_pk),
                info: info.clone(),
                aad: aad.clone(),
                src: filled(plain),
                dst: IoBuf::try_heap(plain.len() + hpke_pk.suite().wire_overhead()).expect("heap"),
            })
            .expect("hpke seal submit");
        let seal_done = only(engine);
        let Done::CryptoPair { dst: sealed_buf, .. } = seal_done.done else {
            panic!("expected CryptoPair");
        };
        let mut sealed_bytes = sealed_buf.as_slice().to_vec();

        let _t = engine
            .submit(SyscallOp::AsymmetricOpen {
                recipient: Arc::clone(&hpke_sk),
                info: info.clone(),
                aad: aad.clone(),
                src: filled(&sealed_bytes),
                dst: IoBuf::try_heap(plain.len()).expect("heap"),
            })
            .expect("hpke open submit");
        let open_done = only(engine);
        assert_eq!(
            open_done.outcome,
            TerminalOutcome::Completed(u32::try_from(plain.len()).expect("u32"))
        );
        let Done::CryptoPair { dst: opened_buf, .. } = open_done.done else {
            panic!("expected CryptoPair");
        };
        assert_eq!(opened_buf.as_slice(), plain);

        let last_idx = sealed_bytes.len() - 1;
        sealed_bytes[last_idx] ^= 0x80;
        let mut wiped = IoBuf::try_heap(plain.len()).expect("heap");
        wiped.fill_from(&vec![0xCC_u8; plain.len()]);
        let _t = engine
            .submit(SyscallOp::AsymmetricOpen {
                recipient: hpke_sk,
                info,
                aad,
                src: filled(&sealed_bytes),
                dst: wiped,
            })
            .expect("hpke bad open");
        let bad_open = only(engine);
        core::assert_matches!(
            bad_open.outcome,
            TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                if error.kind() == ErrorKind::InvalidData
        );
        let Done::CryptoPair { dst: recovered, .. } = bad_open.done else {
            panic!("expected CryptoPair");
        };
        assert!(recovered.is_empty());
    });
}

#[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
#[test]
fn graph_handoff_pipelines_and_fusion() {
    each_transform_engine(|engine| {
        #[cfg(feature = "checksum")]
        {
            use crate::checksum::{ChecksumAlgorithm, checksum};
            let input = b"standalone checksum graph payload";
            let expected = checksum(ChecksumAlgorithm::Crc32c, input);
            let src_fd = engine.register_as::<Seekable>(scratch_fd_with(input)).expect("fd");
            let graph = OpGraph::<Heap>::build(|g| {
                let r =
                    g.read_seekable(src_fd, 0, u32::try_from(input.len()).expect("u32"), &[])?;
                let _c = g.checksum(r, ChecksumAlgorithm::Crc32c, &[])?;
                Ok::<_, Error>(())
            })
            .expect("checksum graph");
            let tickets = engine.submit_graph(graph).expect("submit");
            let done = graph_done(engine, &tickets);
            core::assert_matches!(
                &done[1].done,
                Done::HandoffChecksum(Some(got)) if *got == expected
            );
        }

        #[cfg(all(feature = "compression", feature = "checksum"))]
        {
            use crate::checksum::{ChecksumAlgorithm, checksum};
            use crate::compression::{CompressionAlgorithm, CompressionConfig};

            let raw = b"fused compress + checksum graph pipeline ".repeat(16);
            let expected_comp = {
                let mut tmp = vec![0_u8; raw.len() + 256];
                let n = crate::compression::compress(
                    CompressionConfig::new(CompressionAlgorithm::Lz4Frame),
                    &raw,
                    &mut tmp,
                )
                .expect("comp");
                checksum(ChecksumAlgorithm::Xxh3_64 { seed: 42 }, &tmp[..n])
            };
            let src_fd = engine.register_as::<Seekable>(scratch_fd_with(&raw)).expect("fd");
            let graph = OpGraph::<Heap>::build(|g| {
                let r = g.read_seekable(src_fd, 0, u32::try_from(raw.len()).expect("u32"), &[])?;
                let c =
                    g.compress(r, CompressionConfig::new(CompressionAlgorithm::Lz4Frame), &[])?;
                let _h = g.checksum(c, ChecksumAlgorithm::Xxh3_64 { seed: 42 }, &[])?;
                Ok::<_, Error>(())
            })
            .expect("fused compress+checksum graph");
            let tickets = engine.submit_graph(graph).expect("submit fused");
            let done = graph_done(engine, &tickets);
            core::assert_matches!(done[0].outcome, TerminalOutcome::Completed(_));
            core::assert_matches!(done[1].outcome, TerminalOutcome::Completed(_));
            core::assert_matches!(done[2].outcome, TerminalOutcome::Completed(_));
            core::assert_matches!(&done[2].done, Done::HandoffChecksum(Some(got)) if *got == expected_comp);
        }

        #[cfg(feature = "compression")]
        {
            use crate::compression::{
                CompressionAlgorithm, CompressionConfig, DecompressionConfig,
            };

            let raw = b"repeated graph pipeline input ".repeat(32);
            let src_fd = engine.register_as::<Seekable>(scratch_fd_with(&raw)).expect("src fd");
            let dst_fd = engine.register_as::<Seekable>(scratch_fd_with(&[])).expect("dst fd");
            let len_u32 = u32::try_from(raw.len()).expect("u32");

            let graph = OpGraph::<Heap>::build(|g| {
                let r = g.read_seekable(src_fd, 0, len_u32, &[])?;
                let comp =
                    g.compress(r, CompressionConfig::new(CompressionAlgorithm::Lz4Frame), &[])?;
                #[cfg(feature = "checksum")]
                let _csum = g.checksum(comp, crate::checksum::ChecksumAlgorithm::Crc32c, &[])?;
                #[cfg(feature = "crypto")]
                let _h = g.hash(comp, crate::crypto::HashAlgorithm::Blake3, &[])?;
                let dec = g.decompress(
                    comp,
                    DecompressionConfig::new(CompressionAlgorithm::Lz4Frame),
                    &[],
                )?;
                let _w = g.write_seekable(dst_fd, 0, dec, &[])?;
                Ok::<_, Error>(())
            })
            .expect("graph");
            let tickets = engine.submit_graph(graph).expect("submit");
            let done = graph_done(engine, &tickets);
            for item in &done {
                core::assert_matches!(item.outcome, TerminalOutcome::Completed(_));
            }
        }

        #[cfg(feature = "crypto")]
        {
            use crate::crypto::{
                AeadAad, HpkeInfo, HpkePrivateKey, HpkeSuite, MacAlgorithm, MacKey,
            };
            use alloc::sync::Arc;

            let payload = b"end-to-end hpke graph payload";
            let (sk, pk) =
                HpkePrivateKey::generate(HpkeSuite::P256HkdfSha256Aes128Gcm).expect("hpke");
            let pk = Arc::new(pk);
            let sk = Arc::new(sk);
            let mkey =
                Arc::new(MacKey::from_slice(MacAlgorithm::HmacSha256, b"graph-key").expect("mac"));
            let in_fd = engine.register_as::<Seekable>(scratch_fd_with(payload)).expect("in fd");
            let out_fd = engine.register_as::<Seekable>(scratch_fd_with(&[])).expect("out fd");

            let info = HpkeInfo::from_slice(b"graph-info").expect("info");
            let aad = AeadAad::from_slice(b"graph-aad").expect("aad");

            // Good pipeline: Read -> AsymmetricSeal -> AsymmetricOpen -> WriteSeekable & Mac
            let graph = OpGraph::<Heap>::build(|g| {
                let r =
                    g.read_seekable(in_fd, 0, u32::try_from(payload.len()).expect("u32"), &[])?;
                let sealed =
                    g.asymmetric_seal_handoff(r, Arc::clone(&pk), info.clone(), aad.clone(), &[])?;
                let _tag = g.mac_handoff(sealed, Arc::clone(&mkey), &[])?;
                let opened = g.asymmetric_open_handoff(
                    sealed,
                    Arc::clone(&sk),
                    info.clone(),
                    aad.clone(),
                    &[],
                )?;
                let _w = g.write_seekable(out_fd, 0, opened, &[])?;
                Ok::<_, Error>(())
            })
            .expect("good hpke graph");
            let tickets = engine.submit_graph(graph).expect("submit hpke");
            let done = graph_done(engine, &tickets);
            assert!(done.iter().all(|c| matches!(c.outcome, TerminalOutcome::Completed(_))));

            // Bad pipeline: Wrong AAD in AsymmetricOpen cancels downstream write_seekable.
            let bad_aad = AeadAad::from_slice(b"wrong-aad").expect("bad aad");
            let bad_graph = OpGraph::<Heap>::build(|g| {
                let r =
                    g.read_seekable(in_fd, 0, u32::try_from(payload.len()).expect("u32"), &[])?;
                let sealed = g.asymmetric_seal_handoff(r, pk, info.clone(), aad, &[])?;
                let opened = g.asymmetric_open_handoff(sealed, sk, info, bad_aad, &[])?;
                let _w = g.write_seekable(out_fd, 0, opened, &[])?;
                Ok::<_, Error>(())
            })
            .expect("bad hpke graph");
            let bad_tickets = engine.submit_graph(bad_graph).expect("submit bad hpke");
            let bad_done = graph_done(engine, &bad_tickets);
            core::assert_matches!(
                bad_done[2].outcome,
                TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                    if error.kind() == ErrorKind::InvalidData
            );
            core::assert_matches!(bad_done[3].outcome, TerminalOutcome::Canceled(_));
        }
    });
}
