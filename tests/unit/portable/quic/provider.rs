//! Known answers for each OS primitive behind the provider. Two endpoints
//! on one provider agree even when a primitive is wrong in a symmetric way,
//! so every primitive is pinned against an independent implementation:
//! published vectors where they exist, otherwise fixtures made by OpenSSL
//! with `fixtures/provider_kat.py`.

use super::*;

use rustls::crypto::hash::Hash as _;
use rustls::crypto::hmac::Hmac as _;
use rustls::crypto::tls13::Hkdf as _;
use rustls::pki_types::PrivatePkcs8KeyDer;

/// Decode a hex literal.
#[expect(clippy::panic, reason = "a malformed literal is a bug in the test itself")]
fn hex(text: &str) -> Vec<u8> {
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    assert!(rest.is_empty(), "odd hex length");
    pairs
        .iter()
        .map(|pair| {
            core::str::from_utf8(pair)
                .ok()
                .and_then(|digits| u8::from_str_radix(digits, 16).ok())
                .unwrap_or_else(|| panic!("bad hex {pair:?}"))
        })
        .collect()
}

const MSG: &[u8] = b"charon provider known answer";

/// FIPS 180-4 examples for "abc", one-shot, incremental and forked.
#[test]
fn sha2_matches_fips_180_4() {
    let sha256 = hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    let sha384 = hex("cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163\
         1a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
    for (hash, want) in [(&SHA256, &sha256), (&SHA384, &sha384)] {
        assert_eq!(hash.hash(b"abc").as_ref(), want.as_slice());
        let mut context = hash.start();
        context.update(b"a");
        let mut fork = context.fork();
        context.update(b"bc");
        fork.update(b"bc");
        assert_eq!(context.fork_finish().as_ref(), want.as_slice());
        assert_eq!(fork.finish().as_ref(), want.as_slice());
        assert_eq!(context.finish().as_ref(), want.as_slice());
    }
    let mut sha512 = [0_u8; 64];
    os::digest(Digest::Sha512, b"abc", &mut sha512).expect("SHA-512");
    assert_eq!(
        sha512.as_slice(),
        hex("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")
    );
}

/// RFC 4231 test case 2, with the data split across parts.
#[test]
fn hmac_matches_rfc_4231() {
    let cases = [
        (&HMAC_SHA256, hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")),
        (
            &HMAC_SHA384,
            hex("af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47\
                 e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"),
        ),
    ];
    for (hmac, want) in cases {
        let key = hmac.with_key(b"Jefe");
        assert_eq!(key.sign(&[b"what do ya want for nothing?"]).as_ref(), want.as_slice());
        let split = key.sign_concat(b"what do ", &[b"ya want ", b"for "], b"nothing?");
        assert_eq!(split.as_ref(), want.as_slice());
    }
}

/// RFC 5869 test case 1 through rustls's HKDF over the OS HMAC.
#[test]
fn hkdf_matches_rfc_5869() {
    let salt: Vec<u8> = (0..=0x0c).collect();
    let info: Vec<u8> = (0xf0..=0xf9).collect();
    let expander = HKDF_SHA256.extract_from_secret(Some(&salt), &[0x0b; 22]);
    let mut okm = [0_u8; 42];
    expander.expand_slice(&[&info], &mut okm).expect("42 bytes fit");
    assert_eq!(
        okm.as_slice(),
        hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    );
}

/// McGrew–Viega GCM test cases 2 (AES-128) and 14 (AES-256), plus an
/// OpenSSL vector with authenticated data; a flipped tag bit is refused
/// and the buffer zeroed.
#[test]
fn aes_gcm_matches_known_answers() {
    let cases = [
        (
            vec![0_u8; 16],
            [0_u8; 12],
            &b""[..],
            vec![0_u8; 16],
            hex("0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf"),
        ),
        (
            vec![0_u8; 32],
            [0_u8; 12],
            &b""[..],
            vec![0_u8; 16],
            hex("cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"),
        ),
        (
            vec![0_u8; 32],
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
            &b"header"[..],
            b"charon".to_vec(),
            hex("eba352206f93d191d2a409cb08fa6324cc40fcdeb759"),
        ),
    ];
    for (key, nonce, aad, plain, want) in cases {
        let gcm = os::GcmKey::new(&key).expect("GCM key");
        let mut buf = plain.clone();
        let mut tag = [0_u8; 16];
        gcm.seal(&nonce, aad, &mut buf, &mut tag).expect("seal");
        let (want_body, want_tag) = want.split_at(plain.len());
        assert_eq!(buf, want_body);
        assert_eq!(tag.as_slice(), want_tag);

        gcm.open(&nonce, aad, &mut buf, &tag).expect("open");
        assert_eq!(buf, plain);

        gcm.seal(&nonce, aad, &mut buf, &mut tag).expect("seal");
        tag[0] ^= 1;
        assert!(gcm.open(&nonce, aad, &mut buf, &tag).is_err());
        assert!(buf.iter().all(|&byte| byte == 0), "a refused open leaves no plaintext");
    }
}

/// FIPS-197 Appendix C.1 and C.3, twice each: a block key keeps no state
/// between calls.
#[test]
fn aes_block_matches_fips_197() {
    let plain: [u8; 16] = hex("00112233445566778899aabbccddeeff").try_into().expect("16 bytes");
    let key128: Vec<u8> = (0..16).collect();
    let key256: Vec<u8> = (0..32).collect();
    for (key, want) in [
        (key128, hex("69c4e0d86a7b0430d8cdb78070b4c55a")),
        (key256, hex("8ea2b7ca516745bfeafc49904b496089")),
    ] {
        let block = os::BlockKey::new(&key).expect("block key");
        assert_eq!(block.encrypt(&plain).expect("first block").as_slice(), want);
        assert_eq!(block.encrypt(&plain).expect("second block").as_slice(), want);
    }
}

/// The QUIC packet key for AES-256 seals with the suite's nonce.
#[test]
fn quic_aes_256_packet_key_round_trips() {
    let Some(quic) = TLS13_AES_256_GCM_SHA384.quic else { panic!("AES-256 suite has QUIC keys") };
    let key = quic.packet_key(AeadKey::from([7_u8; 32]), Iv::from([9_u8; 12]));
    let mut payload = b"datagram".to_vec();
    let tag = key.encrypt_in_place(5, b"hdr", &mut payload).expect("seal");
    payload.extend_from_slice(tag.as_ref());
    assert_eq!(key.decrypt_in_place(5, b"hdr", &mut payload).expect("open"), b"datagram");
    payload[0] ^= 1;
    assert!(key.decrypt_in_place(5, b"hdr", &mut payload).is_err());
}

/// ECDH with a fixed private key against OpenSSL's shared secret; this
/// pins CNG's reversed raw-secret order.
#[test]
fn ecdh_matches_openssl() {
    let cases = [
        (
            Group::P256,
            &include_bytes!("fixtures/p256.d")[..],
            &include_bytes!("fixtures/p256.pub")[..],
            &include_bytes!("fixtures/p256.peer")[..],
            &include_bytes!("fixtures/p256.shared")[..],
        ),
        (
            Group::P384,
            &include_bytes!("fixtures/p384.d")[..],
            &include_bytes!("fixtures/p384.pub")[..],
            &include_bytes!("fixtures/p384.peer")[..],
            &include_bytes!("fixtures/p384.shared")[..],
        ),
    ];
    for (group, d, point, peer, shared) in cases {
        let key = os::EcdhKey::from_private(group, d, point).expect("fixed key");
        assert_eq!(key.agree(peer).expect("agree"), shared, "{group:?}");
    }
}

/// X25519 against RFC 7748 §6.1 in both directions; on Windows this pins
/// CNG's little-endian Curve25519 blobs and its reversed raw secret.
#[test]
fn x25519_matches_rfc_7748() {
    let alice_d = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let alice = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let bob_d = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    let bob = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let shared = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    // RFC 7748 §5: the receiver masks the top bit of the u-coordinate.
    let mut bob_high = bob.clone();
    bob_high[31] |= 0x80;
    for (d, share, peer) in
        [(&alice_d, &alice, &bob), (&bob_d, &bob, &alice), (&alice_d, &alice, &bob_high)]
    {
        let key = os::EcdhKey::from_private(Group::X25519, d, share).expect("fixed key");
        assert_eq!(key.agree(peer).expect("agree"), shared);
    }
}

/// Malformed and off-curve peer points are refused, and so is a low-order
/// X25519 share.
#[test]
fn ecdh_refuses_bad_points() {
    let peer = include_bytes!("fixtures/p256.peer");
    let mut off_curve = peer.to_vec();
    off_curve[64] ^= 1;
    let mut compressed = peer.to_vec();
    compressed[0] = 0x02;
    for bad in [&off_curve[..], &compressed[..], &peer[..64], &[0_u8; 65][..]] {
        let (key, _) = os::EcdhKey::generate(Group::P256).expect("key");
        assert!(key.agree(bad).is_err(), "{bad:02x?}");
    }
    let active = SECP256R1.start().expect("start");
    assert_eq!(active.pub_key().len(), 65);
    assert!(active.complete(&off_curve).is_err());

    let active = X25519.start().expect("start");
    assert_eq!(active.pub_key().len(), 32);
    assert!(active.complete(&[0_u8; 32]).is_err(), "low-order share");
    let active = X25519.start().expect("start");
    assert!(active.complete(&[9_u8; 31]).is_err(), "short share");
}

/// Two fresh X25519 keys agree through the rustls interface.
#[test]
fn x25519_round_trips() {
    let (a, b) = (X25519.start().expect("a"), X25519.start().expect("b"));
    let (a_pub, b_pub) = (a.pub_key().to_vec(), b.pub_key().to_vec());
    let ab = a.complete(&b_pub).expect("a agrees");
    let ba = b.complete(&a_pub).expect("b agrees");
    assert_eq!(ab.secret_bytes(), ba.secret_bytes());
}

/// OpenSSL signatures verify; a changed message does not.
#[test]
fn verify_matches_openssl() {
    let cases = [
        (
            VerifyKind::Ecdsa(Curve::P256, Digest::Sha256),
            &include_bytes!("fixtures/p256.pub")[..],
            &include_bytes!("fixtures/p256.sig")[..],
        ),
        (
            VerifyKind::Ecdsa(Curve::P384, Digest::Sha384),
            &include_bytes!("fixtures/p384.pub")[..],
            &include_bytes!("fixtures/p384.sig")[..],
        ),
        (
            VerifyKind::Ecdsa(Curve::P256, Digest::Sha384),
            &include_bytes!("fixtures/p256.pub")[..],
            &include_bytes!("fixtures/p256-sha384.sig")[..],
        ),
        (
            VerifyKind::Ecdsa(Curve::P384, Digest::Sha256),
            &include_bytes!("fixtures/p384.pub")[..],
            &include_bytes!("fixtures/p384-sha256.sig")[..],
        ),
        (
            VerifyKind::RsaPss(Digest::Sha256),
            &include_bytes!("fixtures/rsa.pub")[..],
            &include_bytes!("fixtures/rsa-pss-sha256.sig")[..],
        ),
        (
            VerifyKind::RsaPkcs1(Digest::Sha256),
            &include_bytes!("fixtures/rsa.pub")[..],
            &include_bytes!("fixtures/rsa-pkcs1-sha256.sig")[..],
        ),
        (
            VerifyKind::RsaPss(Digest::Sha384),
            &include_bytes!("fixtures/rsa.pub")[..],
            &include_bytes!("fixtures/rsa-pss-sha384.sig")[..],
        ),
        (
            VerifyKind::RsaPss(Digest::Sha512),
            &include_bytes!("fixtures/rsa.pub")[..],
            &include_bytes!("fixtures/rsa-pss-sha512.sig")[..],
        ),
        (
            VerifyKind::RsaPkcs1(Digest::Sha384),
            &include_bytes!("fixtures/rsa.pub")[..],
            &include_bytes!("fixtures/rsa-pkcs1-sha384.sig")[..],
        ),
        (
            VerifyKind::RsaPkcs1(Digest::Sha512),
            &include_bytes!("fixtures/rsa.pub")[..],
            &include_bytes!("fixtures/rsa-pkcs1-sha512.sig")[..],
        ),
    ];
    for (kind, public, signature) in cases {
        os::verify(kind, public, MSG, signature)
            .unwrap_or_else(|failure| panic!("{kind:?}: {failure}"));
        assert!(os::verify(kind, public, b"another message", signature).is_err(), "{kind:?}");
    }
}

/// Signatures from loaded PKCS#8 keys verify against the pinned verifier.
#[test]
fn signatures_verify() {
    let cases = [
        (
            &include_bytes!("fixtures/leaf.key.der")[..],
            &include_bytes!("fixtures/p256.pub")[..],
            SignatureScheme::ECDSA_NISTP256_SHA256,
            VerifyKind::Ecdsa(Curve::P256, Digest::Sha256),
        ),
        (
            &include_bytes!("fixtures/p384.key.der")[..],
            &include_bytes!("fixtures/p384.pub")[..],
            SignatureScheme::ECDSA_NISTP384_SHA384,
            VerifyKind::Ecdsa(Curve::P384, Digest::Sha384),
        ),
        (
            &include_bytes!("fixtures/rsa.key.der")[..],
            &include_bytes!("fixtures/rsa.pub")[..],
            SignatureScheme::RSA_PSS_SHA256,
            VerifyKind::RsaPss(Digest::Sha256),
        ),
        (
            &include_bytes!("fixtures/rsa.key.der")[..],
            &include_bytes!("fixtures/rsa.pub")[..],
            SignatureScheme::RSA_PSS_SHA512,
            VerifyKind::RsaPss(Digest::Sha512),
        ),
    ];
    for (pkcs8, public, scheme, kind) in cases {
        let key = Keys
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.to_vec())))
            .unwrap_or_else(|error| panic!("{scheme:?}: {error}"));
        let signer = key.choose_scheme(&[scheme]).expect("scheme offered");
        let signature = signer.sign(MSG).expect("sign");
        os::verify(kind, public, MSG, &signature)
            .unwrap_or_else(|failure| panic!("{scheme:?}: {failure}"));
    }
}

/// The record path refuses: QUIC carries no TLS records.
#[test]
fn records_refuse() {
    let mut encrypter = Aead::Aes128Gcm.encrypter(AeadKey::from([0_u8; 32]), Iv::from([0_u8; 12]));
    let message = OutboundPlainMessage {
        typ: rustls::ContentType::ApplicationData,
        version: rustls::ProtocolVersion::TLSv1_3,
        payload: rustls::crypto::cipher::OutboundChunks::Single(b"x"),
    };
    assert!(encrypter.encrypt(message, 0).is_err());
}

/// Two random fills differ.
#[test]
fn random_fills() {
    let (mut first, mut second) = ([0_u8; 32], [0_u8; 32]);
    Random.fill(&mut first).expect("fill");
    Random.fill(&mut second).expect("fill");
    assert_ne!(first, second);
}
