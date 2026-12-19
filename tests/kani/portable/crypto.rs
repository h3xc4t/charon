use super::*;

/// `tls13_next_sequence` never wraps `u64::MAX`, never exceeds `record_limit`,
/// and returns `LimitReached` when exhausted.
#[kani::proof]
fn tls13_sequence_never_wraps_or_exceeds_limit() {
    let next_seq: u64 = kani::any();
    let used: u64 = kani::any();
    let limit: u64 = kani::any();
    match tls13_next_sequence(next_seq, used, limit) {
        Ok((seq, new_next, new_used)) => {
            assert_eq!(seq, next_seq);
            assert!(used < limit);
            assert!(next_seq < u64::MAX);
            assert_eq!(new_next, next_seq + 1);
            assert_eq!(new_used, used + 1);
            assert!(new_used <= limit);
            assert!(remaining_records(next_seq, used, limit) >= 1);
        }
        Err(err) => {
            assert_eq!(err.kind(), ErrorKind::LimitReached);
            assert!(used >= limit || next_seq == u64::MAX);
            assert_eq!(remaining_records(next_seq, used, limit), 0);
        }
    }
}

/// Distinct 64-bit sequence numbers under the same static IV always produce
/// distinct 96-bit TLS 1.3 nonces.
#[kani::proof]
fn tls13_nonce_is_injective_per_sequence() {
    let iv: [u8; AEAD_NONCE_LEN] = kani::any();
    let a: u64 = kani::any();
    let b: u64 = kani::any();
    let na = tls13_nonce(&iv, a);
    let nb = tls13_nonce(&iv, b);
    assert_eq!(na == nb, a == b);
}

/// Valid plaintext lengths round-trip through `tls13_record_header` and
/// `tls13_parse_header`, and lengths above `TLS_MAX_PLAINTEXT_LEN` are refused.
#[kani::proof]
fn tls13_header_round_trips_within_limits() {
    let len: usize = kani::any();
    match tls13_record_header(len) {
        Ok(header) => {
            assert!(len <= TLS_MAX_PLAINTEXT_LEN);
            let body = tls13_parse_header(&header).expect("valid header");
            assert_eq!(body, len + 1 + AEAD_TAG_LEN);
            assert_eq!(tls13_wire_len(len).expect("wire len"), TLS_HEADER_LEN + body);
        }
        Err(err) => {
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(len > TLS_MAX_PLAINTEXT_LEN);
        }
    }
}

/// `tls13_strip_inner_plaintext` accepts only a buffer whose last non-zero
/// byte is a valid `TlsContentType`, returning the exact prefix before it.
#[kani::proof]
#[kani::unwind(6)]
fn tls13_strip_inner_plaintext_accepts_only_valid_content_type() {
    let buf: [u8; 4] = kani::any();
    let len: usize = kani::any_where(|&n| n <= 4);
    let slice = &buf[..len];
    match tls13_strip_inner_plaintext(slice) {
        Ok((pos, ctype)) => {
            assert!(pos < len);
            assert_eq!(slice[pos], ctype.as_byte());
            for i in (pos + 1)..len {
                assert_eq!(slice[i], 0);
            }
        }
        Err(err) => {
            assert_eq!(err.kind(), ErrorKind::InvalidData);
        }
    }
}

/// `AeadNonce::from_slice` accepts strictly 12-byte or 24-byte nonces.
#[kani::proof]
fn aead_nonce_len_is_exact() {
    let raw: [u8; 25] = kani::any();
    let len: usize = kani::any_where(|&n| n <= 25);
    match AeadNonce::from_slice(&raw[..len]) {
        Ok(n) => assert!(n.len() == AEAD_NONCE_LEN || n.len() == AEAD_XNONCE_LEN),
        Err(err) => {
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(len != AEAD_NONCE_LEN && len != AEAD_XNONCE_LEN);
        }
    }
}

/// `HashAlgorithm::validate_digest` accepts fixed digests and XOF lengths in `1..=64`.
#[kani::proof]
fn hash_validate_digest_bounds_xof() {
    let out: u16 = kani::any();
    let alg = match kani::any::<u8>() {
        0 => HashAlgorithm::Sha256,
        1 => HashAlgorithm::Blake3,
        2 => HashAlgorithm::Blake3Xof { output_len: out },
        _ => HashAlgorithm::Shake128 { output_len: out },
    };
    let is_bad_xof = match alg {
        HashAlgorithm::Blake3Xof { output_len }
        | HashAlgorithm::Shake128 { output_len }
        | HashAlgorithm::Shake256 { output_len } => output_len == 0 || output_len > 64,
        _ => false,
    };
    assert_eq!(alg.validate_digest().is_ok(), !is_bad_xof);
}

/// `HpkeSuite::wire_overhead` equals `encapped_len() + tag_len()` without overflow.
#[kani::proof]
fn hpke_wire_overhead_is_exact() {
    let suite = match kani::any::<u8>() {
        0 => HpkeSuite::X25519HkdfSha256Aes128Gcm,
        1 => HpkeSuite::X25519HkdfSha256ChaCha20Poly1305,
        2 => HpkeSuite::P256HkdfSha256Aes128Gcm,
        3 => HpkeSuite::P384HkdfSha384Aes256Gcm,
        _ => HpkeSuite::MlKem768HkdfSha256Aes128Gcm,
    };
    assert_eq!(suite.wire_overhead(), suite.encapped_len() + suite.tag_len());
}

/// Negative control verifying Kani catches impossible `AeadNonce` length assertions.
#[kani::proof]
#[kani::should_panic]
fn crypto_negative_control_panics_on_invalid_nonce_len() {
    let nonce = AeadNonce::from_12([0_u8; AEAD_NONCE_LEN]);
    assert_eq!(nonce.len(), AEAD_XNONCE_LEN, "intentional negative control");
}
