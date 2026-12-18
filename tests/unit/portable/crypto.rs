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
