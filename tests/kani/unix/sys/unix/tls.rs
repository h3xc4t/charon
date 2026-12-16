use super::*;

/// Decoding any bounded kTLS control byte slice never panics, rejects
/// truncation, and returns only a validated `TlsContentType`.
#[kani::proof]
#[kani::unwind(4)]
fn tls_rx_control_decoder_validates_bounds_and_discriminant() {
    let raw: [u8; RX_BYTES] = kani::any();
    let len: usize = kani::any_where(|&n| n <= RX_BYTES);
    let truncated: bool = kani::any();
    let decoded = decode_rx_control(&raw[..len], truncated);
    if truncated {
        assert_eq!(decoded, DecodedTlsControl::Malformed);
    }
    if let DecodedTlsControl::RecordType(ct) = decoded {
        assert_eq!(TlsContentType::from_byte(ct.as_byte()), Some(ct));
    }
}
