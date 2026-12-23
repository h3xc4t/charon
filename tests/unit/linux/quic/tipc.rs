use super::*;
use crate::net::TipcScope;
use crate::quic::AddressValidation;
use core::num::{NonZeroU32, NonZeroUsize};

fn event(kind: u32, port: u32) -> TopologyEvent {
    TopologyEvent { event: kind, port, node: 5, ..bytemuck::Zeroable::zeroed() }
}

#[test]
fn only_a_publication_names_a_peer() {
    let port = NonZeroU32::new(9).expect("port");
    assert_eq!(published(&event(TIPC_PUBLISHED, 9)), Ok(SystemAddress::tipc_socket(port, 5)));
    let refused = |event: &TopologyEvent| published(event).expect_err("refusal").kind();
    assert_eq!(refused(&event(TIPC_SUBSCR_TIMEOUT, 0)), ErrorKind::NotFound);
    assert_eq!(refused(&event(TIPC_PUBLISHED, 0)), ErrorKind::InvalidInput);
    assert_eq!(refused(&event(2, 9)), ErrorKind::InvalidInput, "a withdrawal");
}

#[test]
fn lookups_refuse_reserved_services_and_endless_waits() {
    let forever = Duration::from_millis(u32::MAX.into());
    for (service, timeout) in [(63, Duration::ZERO), (64, forever), (64, Duration::MAX)] {
        let error = resolve_tipc(service, 1, timeout).expect_err("refusal");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }
}

#[test]
fn names_that_are_not_one_socket_return_the_carrier() {
    let (stream, _other) = std::os::unix::net::UnixStream::pair().expect("stream");
    let one = SystemAddress::tipc_socket(NonZeroU32::MIN, 5);
    let scope = TipcScope::Node;
    for key in [
        SystemAddress::service(scope, 64, 1).expect("service"),
        SystemAddress::service_range(scope, 64, 1, 1).expect("range"),
        SystemAddress::radio_short(1, 2),
        one,
    ] {
        assert_eq!(key.is_tipc_socket(), key == one);
        let carrier = Carrier::new(key, None, NonZeroUsize::MIN, AddressValidation::Handshake)
            .expect("carrier");
        let back = Local::tipc(carrier, stream.as_fd()).expect_err("another family");
        assert_eq!(*back.peer(), key);
    }
}
