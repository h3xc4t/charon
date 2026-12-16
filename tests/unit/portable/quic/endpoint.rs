use super::*;

#[test]
fn segmentation_fallback_preserves_datagrams_and_short_tail() {
    let mut pending = PendingSend {
        transmit: Transmit {
            destination: SocketAddr::from(([127, 0, 0, 1], 443)),
            ecn: None,
            size: 7,
            segment_size: Some(3),
            src_ip: None,
        },
        consumed: 0,
    };
    let segment = NonZeroU16::new(3).expect("segment size");
    assert_eq!(
        pending.send_range(SendMode::PreferOffload),
        (7, SendSegmentation::Offload(segment))
    );
    for end in [3, 6, 7] {
        assert_eq!(pending.send_range(SendMode::Single), (end, SendSegmentation::Socket));
        pending.consumed = end;
    }
}
