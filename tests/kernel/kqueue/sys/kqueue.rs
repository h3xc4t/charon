use super::*;
use std::os::fd::AsFd as _;
use std::time::Instant;

#[test]
fn canceled_timer_slot_can_deliver_its_successor() -> Result<(), Error> {
    let kq = notifier()?;
    let modes = super::super::modes::Lock::new(super::super::modes::Shared::new());
    let mut driver = Driver::new(kq.as_fd(), 1, Quirks::empty(), &modes).expect("driver");
    let cookie = |generation| {
        CompletionCookie::for_slot(SyscallOpKind::Timeout, arbitrary_int::u24::new(0), generation)
    };
    let first = cookie(1);
    let next = cookie(2);
    let mut events = VecDeque::new();
    assert!(driver.supports(SyscallOpKind::Timeout));
    assert!(matches!(
        driver.start(first, &Request::Timeout { duration: Duration::from_secs(60) }),
        Start::Accepted
    ));
    driver.cancel(first);
    assert!(matches!(
        driver.start(next, &Request::Timeout { duration: Duration::from_millis(1) }),
        Start::Accepted
    ));
    driver.cancel(first);
    let started = Instant::now();
    while events.len() < 2 && started.elapsed() < Duration::from_secs(5) {
        driver.poll(&mut events, Wait::No)?;
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        events.pop_front().map(|e| (e.cookie, e.result)),
        Some((first, Err(Error::new(ErrorKind::Canceled))))
    );
    assert_eq!(events.pop_front().map(|e| (e.cookie, e.result)), Some((next, Ok(0))));
    driver.poll(&mut events, Wait::No)?;
    assert!(events.is_empty());
    Ok(())
}

#[cfg(target_os = "macos")]
#[path = "../../macos/sys/kqueue.rs"]
mod macos;
