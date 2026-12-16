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
