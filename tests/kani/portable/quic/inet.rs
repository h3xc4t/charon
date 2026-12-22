use super::*;

#[kani::proof]
fn ipv6_admits_only_complete_pinned_packets() {
    let source = [1_u8; 16];
    let destination = [2_u8; 16];
    let route = RawIp::new(destination.into(), source.into()).unwrap();
    let mut packet = [0_u8; 41 + PACKET_LIMIT];
    let version: u8 = kani::any();
    let protocol: u8 = kani::any();
    let reported: u16 = kani::any();
    let from: [u8; 16] = kani::any();
    let to: [u8; 16] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= packet.len());
    packet[0] = version;
    packet[4..6].copy_from_slice(&reported.to_be_bytes());
    packet[6] = protocol;
    packet[8..24].copy_from_slice(&from);
    packet[24..40].copy_from_slice(&to);
    let result = route.decode(&packet[..len]);
    let valid = (0x60..=0x6f).contains(&version)
        && protocol == 253
        && from == source
        && to == destination
        && (1..=1200).contains(&reported)
        && len == 40 + usize::from(reported);
    assert_eq!(result.is_ok(), valid);
    if let Ok(bytes) = result {
        assert_eq!(bytes.len(), usize::from(reported));
    }
}
