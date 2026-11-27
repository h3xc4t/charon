use super::*;
use rustix::event::{EventfdFlags, eventfd};

#[test]
#[expect(clippy::expect_used, reason = "the Linux kernel fixture requires io_uring")]
fn readiness_submits_the_wake_staged_by_collection() {
    let wake = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK).expect("eventfd");
    let mut driver = Driver::new(4, 0, 0, 0, 0, wake.as_fd()).expect("io_uring");
    rustix::io::write(&wake, &1_u64.to_ne_bytes()).expect("notify");
    let mut events = VecDeque::new();
    driver.poll(&mut events, Wait::Yes).expect("consume wake");

    assert!(events.is_empty(), "the wake stays internal");
    assert_eq!(driver.ring.pending(), 1, "replacement wake is staged");
    driver.prepare_readiness().expect("publish replacement");
    assert_eq!(driver.ring.pending(), 0, "the kernel has consumed the replacement");
}
