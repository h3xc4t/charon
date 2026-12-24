use super::*;

#[test]
fn defaults_leave_everything_unset() {
    let sock = SocketSetup::default();
    assert_eq!(sock.common.flags, SocketFlags::empty());
    assert_eq!(sock.common.reuse, None);
    assert_eq!(sock.common.ipv6_v6only, None);
    assert_eq!(sock.common.recv_buffer, None);
    assert_eq!(sock.common.send_buffer, None);
    assert_eq!(sock.common.linger, None);
    assert_eq!(sock.common.keepalive, None);
    assert_eq!(sock.common.ttl, None);
    assert_eq!(sock.common.hop_limit, None);
    assert_eq!(sock.common.tos, None);
    assert_eq!(sock.common.traffic_class, None);
    assert_eq!(sock.common.udp_gso_size, None);

    let accept = AcceptSetup::default();
    assert_eq!(accept.common.flags, AcceptFlags::empty());
    assert_eq!(accept.common.recv_buffer, None);

    let connect = ConnectSetup::default();
    assert_eq!(connect.common.flags, ConnectFlags::empty());
    assert_eq!(connect.common.udp_gso_size, None);

    let sock_new = SocketSetup::new();
    assert_eq!(sock_new.common.flags, SocketFlags::empty());
    let accept_new = AcceptSetup::new();
    assert_eq!(accept_new, accept);
    let connect_new = ConnectSetup::new();
    assert_eq!(connect_new, connect);
}

#[test]
fn duration_conversions_round_and_reject_overflow() {
    assert_eq!(duration_to_secs_ceil_u32(Duration::ZERO), Ok(0));
    assert_eq!(duration_to_secs_ceil_u32(Duration::from_nanos(1)), Ok(1));
    assert_eq!(duration_to_secs_ceil_u32(Duration::from_secs(5)), Ok(5));
    assert_eq!(duration_to_secs_ceil_u16(Duration::from_secs(u64::from(u16::MAX))), Ok(u16::MAX));
    assert_eq!(
        duration_to_secs_ceil_u16(Duration::from_secs(u64::from(u16::MAX) + 1)).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );

    assert_eq!(duration_to_millis_ceil_u32(Duration::ZERO), Ok(0));
    assert_eq!(duration_to_millis_ceil_u32(Duration::from_nanos(1)), Ok(1));
    assert_eq!(duration_to_millis_ceil_u32(Duration::from_millis(250)), Ok(250));
    assert_eq!(duration_to_millis_ceil_u32(Duration::from_micros(1_500_001)), Ok(1501));

    assert_eq!(duration_to_micros_ceil_i32(Duration::ZERO), Ok(0));
    assert_eq!(duration_to_micros_ceil_i32(Duration::from_nanos(1)), Ok(1));
    assert_eq!(duration_to_micros_ceil_i32(Duration::from_micros(50)), Ok(50));
    assert_eq!(duration_to_micros_ceil_i32(Duration::from_nanos(50_001)), Ok(51));
}

#[cfg(all(target_os = "linux", not(miri)))]
#[path = "../../kernel/linux/options/sockets.rs"]
mod linux_sockets;

#[cfg(unix)]
#[path = "../unix/options.rs"]
mod unix_platform;

#[cfg(target_os = "linux")]
#[path = "../linux/options.rs"]
mod linux_platform;
