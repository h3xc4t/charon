#![expect(clippy::similar_names, reason = "algorithm vectors use protocol-standard short names")]

use super::*;

fn decode_hex(hex: &str) -> Vec<u8> {
    let bytes = hex.as_bytes();
    let (pairs, rem) = bytes.as_chunks::<2>();
    assert!(rem.is_empty(), "even hex length");
    let mut out = crate::fallible::vec(pairs.len()).expect("allocate");
    for &[hi, lo] in pairs {
        let hi = char::from(hi).to_digit(16).expect("hex digit");
        let lo = char::from(lo).to_digit(16).expect("hex digit");
        out.push(u8::try_from((hi << 4) | lo).expect("byte"));
    }
    out
}

#[test]
fn nist_fips_180_4_sha2_vectors() {
    assert_eq!(
        hash(HashAlgorithm::Sha256, b"").as_bytes(),
        decode_hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
    assert_eq!(
        hash(HashAlgorithm::Sha256, b"abc").as_bytes(),
        decode_hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        hash(HashAlgorithm::Sha384, b"abc").as_bytes(),
        decode_hex(
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
             8086072ba1e7cc2358baeca134c825a7"
        )
    );
    assert_eq!(
        hash(HashAlgorithm::Sha512, b"abc").as_bytes(),
        decode_hex(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        )
    );
}

#[test]
fn nist_sp_800_38d_aes_gcm_vectors() {
    // Test Case 1: AES-128-GCM empty plaintext, empty AAD
    let k128 = AeadKey::from_slice(AeadAlgorithm::Aes128Gcm, &[0_u8; 16]).expect("128-bit key");
    let nonce = [0_u8; AEAD_NONCE_LEN];
    let mut out = [0_u8; 16];
    let n = aead_seal(&k128, &nonce, b"", b"", &mut out).expect("seal");
    assert_eq!(n, 16);
    assert_eq!(out.as_slice(), decode_hex("58e2fccefa7e3061367f1d57a4e7455a"));

    // Test Case 2: AES-128-GCM 16 zero bytes
    let mut ct2 = [0_u8; 32];
    let n2 = aead_seal(&k128, &nonce, b"", &[0_u8; 16], &mut ct2).expect("seal");
    assert_eq!(n2, 32);
    assert_eq!(
        ct2.as_slice(),
        decode_hex("0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf")
    );
    let mut pt2 = [0xAA_u8; 16];
    let pn2 = aead_open(&k128, &nonce, b"", &ct2, &mut pt2).expect("open");
    assert_eq!(pn2, 16);
    assert_eq!(pt2, [0_u8; 16]);

    // Test Case 13 & 14: AES-256-GCM
    let k256 = AeadKey::from_slice(AeadAlgorithm::Aes256Gcm, &[0_u8; 32]).expect("256-bit key");
    let mut out13 = [0_u8; 16];
    assert_eq!(aead_seal(&k256, &nonce, b"", b"", &mut out13).expect("seal"), 16);
    assert_eq!(out13.as_slice(), decode_hex("530f8afbc74536b9a963b4f1c4cb738b"));

    let mut ct14 = [0_u8; 32];
    assert_eq!(aead_seal(&k256, &nonce, b"", &[0_u8; 16], &mut ct14).expect("seal"), 32);
    assert_eq!(
        ct14.as_slice(),
        decode_hex("cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919")
    );
    let mut pt14 = [0x55_u8; 16];
    assert_eq!(aead_open(&k256, &nonce, b"", &ct14, &mut pt14).expect("open"), 16);
    assert_eq!(pt14, [0_u8; 16]);
}

#[test]
fn rfc_8439_chacha20_poly1305_vector() {
    let key_bytes = decode_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    let nonce: [u8; 12] = decode_hex("070000004041424344454647").try_into().expect("nonce");
    let aad = decode_hex("50515253c0c1c2c3c4c5c6c7");
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_ct = decode_hex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
         3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
         92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
         3ff4def08e4b7a9de576d26586cec64b6116",
    );
    let expected_tag = decode_hex("1ae10b594f09e26a7e902ecbd0600691");

    let key = AeadKey::from_slice(AeadAlgorithm::ChaCha20Poly1305, &key_bytes).expect("key");
    let mut sealed = vec![0_u8; plaintext.len() + AEAD_TAG_LEN];
    let n = aead_seal(&key, &nonce, &aad, plaintext, &mut sealed).expect("seal");
    assert_eq!(n, plaintext.len() + AEAD_TAG_LEN);
    assert_eq!(&sealed[..plaintext.len()], expected_ct.as_slice());
    assert_eq!(&sealed[plaintext.len()..], expected_tag.as_slice());

    let mut opened = vec![0_u8; plaintext.len()];
    let m = aead_open(&key, &nonce, &aad, &sealed, &mut opened).expect("open");
    assert_eq!(m, plaintext.len());
    assert_eq!(opened.as_slice(), plaintext);
}

#[test]
fn rfc_8448_tls13_record_vectors() {
    // RFC 8448 Section 3: Client Finished handshake record (seq 0)
    let client_hs_key = decode_hex("dbfaa693d1762c5b666af5d950258d01");
    let client_hs_iv: [u8; 12] = decode_hex("5bd3c71b836e0b76bb73265f").try_into().expect("iv");
    let client_finished_pt =
        decode_hex("14000020a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61");
    let client_finished_wire = decode_hex(
        "170303003575ec4dc238cce60b298044a71e219c56cc77b0517fe9b93c7a4bfc\
         44d87f38f80338ac98fc46deb384bd1caeacab6867d726c40546",
    );

    let tx_hs = TlsRecordCipher::new(
        TlsTrafficKey::new(
            AeadKey::from_slice(AeadAlgorithm::Aes128Gcm, &client_hs_key).expect("key"),
            client_hs_iv,
            0,
        )
        .expect("tx hs"),
    );
    let rx_hs = TlsRecordCipher::new(
        TlsTrafficKey::new(
            AeadKey::from_slice(AeadAlgorithm::Aes128Gcm, &client_hs_key).expect("key"),
            client_hs_iv,
            0,
        )
        .expect("rx hs"),
    );

    let mut wire = [0_u8; 128];
    let wire_len = tx_hs
        .seal_record(TlsContentType::Handshake, &client_finished_pt, &mut wire)
        .expect("seal client finished");
    assert_eq!(&wire[..wire_len], client_finished_wire.as_slice());
    assert_eq!(tx_hs.next_sequence(), 1);

    let mut out = [0_u8; 64];
    let (pt_len, ctype) = rx_hs.open_record(&client_finished_wire, &mut out).expect("open");
    assert_eq!((pt_len, ctype), (client_finished_pt.len(), TlsContentType::Handshake));
    assert_eq!(&out[..pt_len], client_finished_pt.as_slice());
    assert_eq!(rx_hs.next_sequence(), 1);

    // RFC 8448 Section 3: Server application_data record (seq 1, after NewSessionTicket seq 0)
    let server_app_key = decode_hex("9f02283b6c9c07efc26bb9f2ac92e356");
    let server_app_iv: [u8; 12] = decode_hex("cf782b88dd83549aadf1e984").try_into().expect("iv");
    let server_app_pt: Vec<u8> = (0_u8..50).collect();
    let server_app_wire = decode_hex(
        "17030300432e937e11ef4ac740e538ad36005fc4a46932fc3225d05f82aa1b36\
         e30efaf97d90e6dffc602dcb501a59a8fcc49c4bf2e5f0a21c0047c2abf33254\
         0dd032e167c2955d",
    );

    let tx_app = TlsRecordCipher::new(
        TlsTrafficKey::new(
            AeadKey::from_slice(AeadAlgorithm::Aes128Gcm, &server_app_key).expect("key"),
            server_app_iv,
            1,
        )
        .expect("tx app"),
    );
    let rx_app = TlsRecordCipher::new(
        TlsTrafficKey::new(
            AeadKey::from_slice(AeadAlgorithm::Aes128Gcm, &server_app_key).expect("key"),
            server_app_iv,
            1,
        )
        .expect("rx app"),
    );

    let wire_len = tx_app
        .seal_record(TlsContentType::ApplicationData, &server_app_pt, &mut wire)
        .expect("seal server app");
    assert_eq!(&wire[..wire_len], server_app_wire.as_slice());
    assert_eq!(tx_app.next_sequence(), 2);

    let (pt_len, ctype) = rx_app.open_record(&server_app_wire, &mut out).expect("open server app");
    assert_eq!((pt_len, ctype), (50, TlsContentType::ApplicationData));
    assert_eq!(&out[..pt_len], server_app_pt.as_slice());
    assert_eq!(rx_app.next_sequence(), 2);
}

#[test]
fn auth_failure_zeroes_output_and_preserves_tls_sequence() {
    let key = AeadKey::from_slice(AeadAlgorithm::Aes256Gcm, &[0x11_u8; 32]).expect("key");
    let nonce = [0x22_u8; AEAD_NONCE_LEN];
    let mut sealed = [0_u8; 32];
    aead_seal(&key, &nonce, b"aad", b"secret plaintext", &mut sealed).expect("seal");

    // Flip one bit in the tag.
    sealed[31] ^= 0x01;
    let mut dst = [0xCC_u8; 16];
    let err = aead_open(&key, &nonce, b"aad", &sealed, &mut dst).expect_err("bad tag");
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert_eq!(dst, [0_u8; 16], "failed open must wipe destination");

    // TLS 1.3 record auth failure leaves caller output pristine and sequence unchanged.
    let tx = TlsRecordCipher::new(
        TlsTrafficKey::new(
            AeadKey::from_slice(AeadAlgorithm::ChaCha20Poly1305, &[0x33_u8; 32]).expect("k"),
            [0x44_u8; 12],
            7,
        )
        .expect("tx"),
    );
    let rx = TlsRecordCipher::new(
        TlsTrafficKey::new(
            AeadKey::from_slice(AeadAlgorithm::ChaCha20Poly1305, &[0x33_u8; 32]).expect("k"),
            [0x44_u8; 12],
            7,
        )
        .expect("rx"),
    );
    let mut wire = [0_u8; 64];
    let wire_len = tx.seal_record(TlsContentType::Alert, b"\x01\x00", &mut wire).expect("seal");
    let mut tampered = wire[..wire_len].to_vec();
    tampered[wire_len - 1] ^= 0x80;

    let mut sentinel = [0xEE_u8; 16];
    let err = rx.open_record_from_scratch(&mut tampered, &mut sentinel).expect_err("tampered");
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert_eq!(sentinel, [0xEE_u8; 16], "caller output untouched on auth failure");
    assert!(tampered.iter().all(|&b| b == 0), "scratch buffer wiped");
    assert_eq!(rx.next_sequence(), 7, "sequence not incremented on failure");

    // Authentic record still opens with sequence 7.
    let (n, ctype) = rx.open_record(&wire[..wire_len], &mut sentinel).expect("valid");
    assert_eq!((n, ctype), (2, TlsContentType::Alert));
    assert_eq!(&sentinel[..n], b"\x01\x00");
    assert_eq!(rx.next_sequence(), 8);
}

#[test]
fn record_and_sequence_limits_refuse_before_reuse() {
    let key = AeadKey::from_slice(AeadAlgorithm::Aes128Gcm, &[0x55_u8; 16]).expect("key");
    let traffic = TlsTrafficKey::new(key, [0x66_u8; 12], 0)
        .expect("traffic")
        .with_record_limit(2)
        .expect("limit 2");
    let tx = TlsRecordCipher::new(traffic);
    assert_eq!(tx.remaining_records(), 2);

    let mut out = [0_u8; 64];
    tx.seal_record(TlsContentType::ApplicationData, b"one", &mut out).expect("1");
    tx.seal_record(TlsContentType::ApplicationData, b"two", &mut out).expect("2");
    assert_eq!(tx.remaining_records(), 0);
    let err =
        tx.seal_record(TlsContentType::ApplicationData, b"three", &mut out).expect_err("exhausted");
    assert_eq!(err.kind(), ErrorKind::LimitReached);
    assert_eq!(tx.next_sequence(), 2);

    // Sequence ceiling near u64::MAX never wraps.
    let near_max = TlsTrafficKey::new(
        AeadKey::from_slice(AeadAlgorithm::ChaCha20Poly1305, &[0x77_u8; 32]).expect("key"),
        [0x88_u8; 12],
        u64::MAX - 1,
    )
    .expect("near max");
    let tx_max = TlsRecordCipher::new(near_max);
    assert_eq!(tx_max.remaining_records(), 1);
    tx_max.seal_record(TlsContentType::ApplicationData, b"last", &mut out).expect("last");
    assert_eq!(tx_max.remaining_records(), 0);
    let err = tx_max
        .seal_record(TlsContentType::ApplicationData, b"wrap", &mut out)
        .expect_err("no wrap");
    assert_eq!(err.kind(), ErrorKind::LimitReached);

    // Oversized plaintext rejected before mutating sequence.
    let oversized = vec![0_u8; TLS_MAX_PLAINTEXT_LEN + 1];
    let mut big_out = vec![0_u8; TLS_MAX_WIRE_LEN + 64];
    let err = tx
        .seal_record(TlsContentType::ApplicationData, &oversized, &mut big_out)
        .expect_err("too big");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
}

#[test]
fn keys_redact_debug_and_validate_lengths() {
    let key = AeadKey::from_slice(AeadAlgorithm::Aes128Gcm, &[0xAB_u8; 16]).expect("key");
    let dbg = format!("{key:?}");
    assert!(dbg.contains("[redacted]"));
    assert!(!dbg.contains("171"));

    let bad = AeadKey::from_slice(AeadAlgorithm::Aes128Gcm, &[0_u8; 32]).expect_err("wrong len");
    assert_eq!(bad.kind(), ErrorKind::InvalidInput);
    let bad_seq = TlsTrafficKey::new(key, [0_u8; 12], u64::MAX).expect_err("u64::MAX");
    assert_eq!(bad_seq.kind(), ErrorKind::InvalidInput);
}

#[test]
fn blake_sha3_and_xof_vectors() {
    assert_eq!(
        try_hash(HashAlgorithm::Blake3, b"").expect("blake3").as_bytes(),
        decode_hex("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
    );
    assert_eq!(
        try_hash(HashAlgorithm::Blake2b512, b"abc").expect("blake2b").as_bytes(),
        decode_hex(
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
             7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        )
    );
    assert_eq!(
        try_hash(HashAlgorithm::Blake2s256, b"abc").expect("blake2s").as_bytes(),
        decode_hex("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982")
    );
    let b2b_256 = try_hash(HashAlgorithm::Blake2b256, b"abc").expect("blake2b256");
    assert_eq!(b2b_256.len(), 32);

    assert_eq!(
        try_hash(HashAlgorithm::Sha3_256, b"").expect("sha3-256 empty").as_bytes(),
        decode_hex("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
    );
    assert_eq!(
        try_hash(HashAlgorithm::Sha3_256, b"abc").expect("sha3-256 abc").as_bytes(),
        decode_hex("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
    );
    assert_eq!(
        try_hash(HashAlgorithm::Sha3_384, b"").expect("sha3-384 empty").as_bytes(),
        decode_hex(
            "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2a\
             c3713831264adb47fb6bd1e058d5f004"
        )
    );
    assert_eq!(
        try_hash(HashAlgorithm::Sha3_512, b"").expect("sha3-512 empty").as_bytes(),
        decode_hex(
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6\
             15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        )
    );

    let mut shake128_out = [0_u8; 32];
    let n = xof_squeeze(HashAlgorithm::Shake128 { output_len: 32 }, b"", &mut shake128_out)
        .expect("shake128");
    assert_eq!(n, 32);
    assert_eq!(
        shake128_out.as_slice(),
        decode_hex("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
    );

    let mut shake256_out = [0_u8; 32];
    xof_squeeze(HashAlgorithm::Shake256 { output_len: 32 }, b"", &mut shake256_out)
        .expect("shake256");
    assert_eq!(
        shake256_out.as_slice(),
        decode_hex("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f")
    );

    let mut blake3_xof = [0_u8; 64];
    xof_squeeze(HashAlgorithm::Blake3Xof { output_len: 64 }, b"", &mut blake3_xof)
        .expect("blake3 xof");
    assert_eq!(&blake3_xof[..32], try_hash(HashAlgorithm::Blake3, b"").expect("b3").as_bytes());

    // digest-bounded XOF > 64 bytes or zero length returns InvalidInput.
    assert_eq!(
        try_hash(HashAlgorithm::Blake3Xof { output_len: 65 }, b"").unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    let mut tiny_dst = [0_u8; 16];
    assert_eq!(
        xof_squeeze(HashAlgorithm::Sha256, b"", &mut tiny_dst).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        xof_squeeze(HashAlgorithm::Shake128 { output_len: 0 }, b"", &mut shake128_out)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
}

#[test]
fn xchacha20_poly1305_and_aes_gcm_siv() {
    // RFC 8452 C.1: AES-128-GCM-SIV empty plaintext, empty AAD
    let k128_siv = AeadKey::from_slice(
        AeadAlgorithm::Aes128GcmSiv,
        &decode_hex("01000000000000000000000000000000"),
    )
    .expect("k128 siv");
    let nonce_siv = decode_hex("030000000000000000000000");
    let mut sealed_empty = [0_u8; 16];
    let n = aead_seal(&k128_siv, &nonce_siv, b"", b"", &mut sealed_empty).expect("siv seal");
    assert_eq!(n, 16);
    assert_eq!(sealed_empty.as_slice(), decode_hex("dc20e2d83f25705bb49e439eca56de25"));

    // AES-256-GCM-SIV & XChaCha20-Poly1305 round-trips + tamper wipe
    let k256_siv =
        AeadKey::from_slice(AeadAlgorithm::Aes256GcmSiv, &[0x31_u8; 32]).expect("siv256");
    let mut ct = [0_u8; 64];
    let clen = aead_seal(&k256_siv, &[0x05_u8; 12], b"aad", b"gcm-siv message", &mut ct)
        .expect("siv256 seal");
    let mut pt = [0xAA_u8; 32];
    let plen =
        aead_open(&k256_siv, &[0x05_u8; 12], b"aad", &ct[..clen], &mut pt).expect("siv256 open");
    assert_eq!(&pt[..plen], b"gcm-siv message");

    let xkey =
        AeadKey::from_slice(AeadAlgorithm::XChaCha20Poly1305, &[0x57_u8; 32]).expect("xchacha");
    assert_eq!(
        aead_seal(&xkey, &[0_u8; 12], b"", b"x", &mut ct).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    let xnonce = [0x9A_u8; AEAD_XNONCE_LEN];
    let xlen =
        aead_seal(&xkey, &xnonce, b"xaad", b"extended nonce payload", &mut ct).expect("xseal");
    let xplen = aead_open(&xkey, &xnonce, b"xaad", &ct[..xlen], &mut pt).expect("xopen");
    assert_eq!(&pt[..xplen], b"extended nonce payload");

    ct[xlen - 1] ^= 0x40;
    let mut wiped = vec![0xEE_u8; xplen];
    assert_eq!(
        aead_open(&xkey, &xnonce, b"xaad", &ct[..xlen], &mut wiped).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    assert!(wiped.iter().all(|&b| b == 0), "tampered xchacha must zero dst");
}

#[test]
fn mac_and_kdf_vectors() {
    // RFC 4231 Test Case 2 & Test Case 6
    let jefe = MacKey::from_slice(MacAlgorithm::HmacSha256, b"Jefe").expect("jefe");
    assert!(format!("{jefe:?}").contains("[redacted]"));
    let tag2 = mac(&jefe, b"what do ya want for nothing?").expect("hmac2");
    assert_eq!(
        tag2.as_bytes(),
        decode_hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    );
    mac_verify(&jefe, b"what do ya want for nothing?", tag2.as_bytes()).expect("verify ok");
    let mut bad_tag = tag2.as_bytes().to_vec();
    bad_tag[0] ^= 1;
    assert_eq!(
        mac_verify(&jefe, b"what do ya want for nothing?", &bad_tag).unwrap_err().kind(),
        ErrorKind::InvalidData
    );

    let long_key = MacKey::from_slice(MacAlgorithm::HmacSha256, &[0xAA_u8; 131]).expect("long key");
    let tag6 =
        mac(&long_key, b"Test Using Larger Than Block-Size Key - Hash Key First").expect("tc6");
    assert_eq!(
        tag6.as_bytes(),
        decode_hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
    );

    for alg in [
        MacAlgorithm::HmacSha384,
        MacAlgorithm::HmacSha512,
        MacAlgorithm::HmacSha3_256,
        MacAlgorithm::HmacSha3_512,
        MacAlgorithm::Blake3Keyed,
        MacAlgorithm::Blake2bMac,
        MacAlgorithm::Blake2sMac,
    ] {
        let key_bytes = [0x24_u8; 32];
        let k = MacKey::from_slice(alg, &key_bytes).expect("mac key");
        let t = mac(&k, b"charon mac message").expect("mac");
        assert_eq!(t.len(), alg.tag_len());
        mac_verify(&k, b"charon mac message", t.as_bytes()).expect("mac verify");
    }

    // RFC 5869 HKDF-SHA256 Test Case 1 & Test Case 3
    let ikm = KdfKey::from_slice(KdfAlgorithm::HkdfSha256, &[0x0B_u8; 22]).expect("ikm");
    assert!(format!("{ikm:?}").contains("[redacted]"));
    let p1 = KdfParams::new(
        &decode_hex("000102030405060708090a0b0c"),
        &decode_hex("f0f1f2f3f4f5f6f7f8f9"),
        42,
    )
    .expect("p1");
    let mut okm1 = [0_u8; 42];
    assert_eq!(kdf_derive(&ikm, &p1, &mut okm1).expect("hkdf1"), 42);
    assert_eq!(
        okm1.as_slice(),
        decode_hex(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        )
    );

    let p3 = KdfParams::new(b"", b"", 42).expect("p3");
    let mut okm3 = [0_u8; 42];
    kdf_derive(&ikm, &p3, &mut okm3).expect("hkdf3");
    assert_eq!(
        okm3.as_slice(),
        decode_hex(
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        )
    );

    // BLAKE3 derive_key validates empty salt and UTF-8 context.
    let b3k = KdfKey::from_slice(KdfAlgorithm::Blake3DeriveKey, b"seed-material").expect("b3k");
    let bp = KdfParams::new(b"", b"charon kdf context v1", 32).expect("bp");
    let mut out32 = [0_u8; 32];
    assert_eq!(kdf_derive(&b3k, &bp, &mut out32).expect("b3 derive"), 32);
    assert_eq!(kdf_derive(&b3k, &p1, &mut okm1).unwrap_err().kind(), ErrorKind::InvalidInput);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "RFC vectors cover signature, key exchange and HPKE variants"
)]
fn signatures_and_key_exchange_and_hpke_vectors() {
    // RFC 8032 Ed25519 Test Vector 1 (empty message)
    let ed_seed: [u8; 32] =
        decode_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .try_into()
            .expect("seed");
    let ed_sk = SigningKey::ed25519_from_seed(&ed_seed);
    assert!(format!("{ed_sk:?}").contains("[redacted]"));
    let ed_vk = ed_sk.verifying_key().expect("vk");
    let mut sig = [0_u8; SIGNATURE_MAX_LEN];
    let slen = sign(&ed_sk, b"", &mut sig).expect("ed sign");
    assert_eq!(slen, 64);
    assert_eq!(
        &sig[..64],
        decode_hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        .as_slice()
    );
    verify(&ed_vk, b"", &sig[..64]).expect("ed verify");
    assert_eq!(verify(&ed_vk, b"tamper", &sig[..64]).unwrap_err().kind(), ErrorKind::InvalidData);
    // Strict verification rejects zeroized/small-order canonicalization failures.
    let zero_vk = VerifyingKey::from_raw(VerifyAlgorithm::Ed25519, &[0_u8; 32]);
    if let Ok(vk0) = zero_vk {
        assert_eq!(verify(&vk0, b"", &[0_u8; 64]).unwrap_err().kind(), ErrorKind::InvalidData);
    }

    // OpenSSL-generated ECDSA P-256, P-384, cross-digest, and RSA fixtures.
    let msg = b"charon provider known answer";
    let p256_sk = SigningKey::from_raw_bytes(
        SignAlgorithm::EcdsaP256Sha256,
        include_bytes!("quic/fixtures/p256.d"),
    )
    .expect("p256 sk");
    let p256_vk = VerifyingKey::from_raw(
        VerifyAlgorithm::EcdsaP256Sha256,
        include_bytes!("quic/fixtures/p256.pub"),
    )
    .expect("p256 vk");
    verify(&p256_vk, msg, include_bytes!("quic/fixtures/p256.sig")).expect("p256 kat");
    let p256_cross = VerifyingKey::from_raw(
        VerifyAlgorithm::EcdsaP256Sha384,
        include_bytes!("quic/fixtures/p256.pub"),
    )
    .expect("p256 cross");
    verify(&p256_cross, msg, include_bytes!("quic/fixtures/p256-sha384.sig")).expect("p256 sha384");
    let s256 = sign(&p256_sk, msg, &mut sig).expect("sign p256");
    verify(&p256_vk, msg, &sig[..s256]).expect("verify p256 own");

    let p384_vk = VerifyingKey::from_raw(
        VerifyAlgorithm::EcdsaP384Sha384,
        include_bytes!("quic/fixtures/p384.pub"),
    )
    .expect("p384 vk");
    verify(&p384_vk, msg, include_bytes!("quic/fixtures/p384.sig")).expect("p384 kat");
    let p384_cross = VerifyingKey::from_raw(
        VerifyAlgorithm::EcdsaP384Sha256,
        include_bytes!("quic/fixtures/p384.pub"),
    )
    .expect("p384 cross");
    verify(&p384_cross, msg, include_bytes!("quic/fixtures/p384-sha256.sig")).expect("p384 sha256");

    #[cfg(not(miri))]
    {
        let p384_sk = SigningKey::from_pkcs8_der(
            SignAlgorithm::EcdsaP384Sha384,
            include_bytes!("quic/fixtures/p384.key.der"),
        )
        .expect("p384 pkcs8");
        let s384 = sign(&p384_sk, msg, &mut sig).expect("sign p384");
        verify(&p384_vk, msg, &sig[..s384]).expect("verify p384 own");

        let rsa_sk = SigningKey::from_pkcs8_der(
            SignAlgorithm::RsaPssSha256,
            include_bytes!("quic/fixtures/rsa.key.der"),
        )
        .expect("rsa pkcs8");
        let srsa = sign(&rsa_sk, msg, &mut sig).expect("sign rsa");
        let rsa_vk = VerifyingKey::from_raw(
            VerifyAlgorithm::RsaPssSha256,
            include_bytes!("quic/fixtures/rsa.pub"),
        )
        .expect("rsa vk");
        verify(&rsa_vk, msg, &sig[..srsa]).expect("verify rsa own");
        verify(&rsa_vk, msg, include_bytes!("quic/fixtures/rsa-pss-sha256.sig"))
            .expect("rsa pss kat");
        let rsa_pkcs1 = VerifyingKey::from_raw(
            VerifyAlgorithm::RsaPkcs1v15Sha512,
            include_bytes!("quic/fixtures/rsa.pub"),
        )
        .expect("rsa pkcs1");
        verify(&rsa_pkcs1, msg, include_bytes!("quic/fixtures/rsa-pkcs1-sha512.sig"))
            .expect("rsa pkcs1 kat");
    }

    // RFC 7748 Section 6.1 X25519
    let alice = KeyExchangeSecret::from_bytes(
        KeyExchangeAlgorithm::X25519,
        &decode_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"),
    )
    .expect("alice");
    assert!(format!("{alice:?}").contains("[redacted]"));
    let bob_pub = decode_hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let mut shared = [0_u8; 48];
    let klen = key_exchange(&alice, &bob_pub, &mut shared).expect("x25519");
    assert_eq!(klen, 32);
    assert_eq!(
        &shared[..32],
        decode_hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742").as_slice()
    );
    // All-zero low-order peer output rejected.
    assert_eq!(
        key_exchange(&alice, &[0_u8; 32], &mut shared).unwrap_err().kind(),
        ErrorKind::InvalidData
    );

    // ECDH P-256 / P-384 against OpenSSL fixtures
    let p256_kx = KeyExchangeSecret::from_bytes(
        KeyExchangeAlgorithm::EcdhP256,
        include_bytes!("quic/fixtures/p256.d"),
    )
    .expect("p256 kx");
    assert_eq!(
        key_exchange(&p256_kx, include_bytes!("quic/fixtures/p256.peer"), &mut shared)
            .expect("p256 ecdh"),
        32
    );
    assert_eq!(&shared[..32], include_bytes!("quic/fixtures/p256.shared"));

    let p384_kx = KeyExchangeSecret::from_bytes(
        KeyExchangeAlgorithm::EcdhP384,
        include_bytes!("quic/fixtures/p384.d"),
    )
    .expect("p384 kx");
    assert_eq!(
        key_exchange(&p384_kx, include_bytes!("quic/fixtures/p384.peer"), &mut shared)
            .expect("p384 ecdh"),
        48
    );
    assert_eq!(&shared[..48], include_bytes!("quic/fixtures/p384.shared"));

    // RFC 9180 HPKE Base mode round-trips + tamper zeroization
    let suites = [
        HpkeSuite::X25519HkdfSha256Aes128Gcm,
        HpkeSuite::X25519HkdfSha256ChaCha20Poly1305,
        HpkeSuite::P256HkdfSha256Aes128Gcm,
        HpkeSuite::P384HkdfSha384Aes256Gcm,
    ];
    for suite in suites {
        hpke_round_trip(suite);
    }
}

#[test]
#[cfg_attr(
    all(miri, target_arch = "aarch64"),
    ignore = "ml-kem 0.3.8 mandates NEON on AArch64; Miri cannot interpret vqrdmulhq_s16"
)]
fn ml_kem_and_hpke_round_trip() {
    // ML-KEM-768 encap / decap round-trip
    let mlkem_sk =
        KeyExchangeSecret::from_bytes(KeyExchangeAlgorithm::MlKem768, &[0x42_u8; 64]).expect("kem");
    let mut ek = crate::fallible::vec(KeyExchangeAlgorithm::MlKem768.public_len()).expect("alloc");
    ek.resize(KeyExchangeAlgorithm::MlKem768.public_len(), 0);
    assert_eq!(mlkem_sk.public_bytes(&mut ek).expect("ek"), 1184);
    let mut ct_kem = crate::fallible::vec(1088).expect("alloc");
    ct_kem.resize(1088, 0);
    let mut ss_enc = [0_u8; 32];
    ml_kem768_encapsulate(&ek, &mut ct_kem, &mut ss_enc).expect("encap");
    let mut ss_dec = [0_u8; 32];
    key_exchange(&mlkem_sk, &ct_kem, &mut ss_dec).expect("decap");
    assert_eq!(ss_enc, ss_dec);

    hpke_round_trip(HpkeSuite::MlKem768HkdfSha256Aes128Gcm);
}

fn hpke_round_trip(suite: HpkeSuite) {
    let (sk, pk) = HpkePrivateKey::generate(suite).expect("hpke gen");
    assert!(format!("{sk:?}").contains("[redacted]"));
    let msg_pt = b"hpke secret envelope";
    let sealed_len = msg_pt.len().checked_add(suite.wire_overhead()).expect("sealed length");
    let mut sealed = crate::fallible::vec(sealed_len).expect("alloc");
    sealed.resize(sealed_len, 0);
    let n = hpke_seal(&pk, b"info", b"aad", msg_pt, &mut sealed).expect("hpke seal");
    let mut opened = [0xAA_u8; 64];
    let m = hpke_open(&sk, b"info", b"aad", &sealed[..n], &mut opened).expect("hpke open");
    assert_eq!(&opened[..m], msg_pt);

    // Wrong AAD fails authentication and wipes destination slice.
    let mut wiped = vec![0xBB_u8; msg_pt.len()];
    assert_eq!(
        hpke_open(&sk, b"info", b"wrong", &sealed[..n], &mut wiped).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    assert!(wiped.iter().all(|&b| b == 0), "hpke open failure must wipe dst");
}
