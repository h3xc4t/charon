use super::*;
use rustix::event::{EventfdFlags, eventfd};

#[test]
fn readiness_publishes_a_staged_wake() {
    let wake = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK).expect("eventfd");
    let mut driver = Driver::new(4, 0, 0, 0, 0, wake.as_fd()).expect("io_uring");

    // The first wake and any replacement staged by collection use the same SQ path.
    assert_eq!(driver.ring.pending(), 1, "wake is staged");
    driver.prepare_readiness().expect("publish wake");
    assert_eq!(driver.ring.pending(), 0, "the kernel has consumed the wake");
}
