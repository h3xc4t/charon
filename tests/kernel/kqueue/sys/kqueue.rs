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

#[test]
fn notifier_handles_saturation_and_wakes_again() -> Result<(), Error> {
    let kq = notifier()?;
    let modes = super::super::modes::Lock::new(super::super::modes::Shared::new());
    let mut driver = Driver::new(kq.as_fd(), 1, Quirks::empty(), &modes).expect("driver");
    let mut events = VecDeque::new();

    // Saturate EVFILT_USER with many triggers before draining.
    for _ in 0..1024 {
        notify(&kq);
    }
    driver.poll(&mut events, Wait::Yes)?;
    assert!(events.is_empty());

    // After EV_CLEAR drains the coalesced trigger, a fresh trigger from
    // another thread must still wake a blocking poll.
    let kq_dup = kq.try_clone().expect("clone kq");
    std::thread::scope(|scope| {
        scope.spawn(move || {
            std::thread::sleep(Duration::from_millis(10));
            notify(&kq_dup);
        });
        let started = Instant::now();
        driver.poll(&mut events, Wait::Yes).expect("poll after saturation");
        assert!(started.elapsed() < Duration::from_secs(5), "fresh wakeup must not stall");
    });
    assert!(events.is_empty());
    Ok(())
}

#[test]
fn notifier_delivers_every_wakeup_across_threads() -> Result<(), Error> {
    use portable_atomic::{AtomicUsize, Ordering};

    const ROUNDS: usize = 200;
    let kq = notifier()?;
    let modes = super::super::modes::Lock::new(super::super::modes::Shared::new());
    let mut driver = Driver::new(kq.as_fd(), 1, Quirks::empty(), &modes).expect("driver");
    let kq_dup = kq.try_clone().expect("clone kq");
    let posted = AtomicUsize::new(0);
    let observed = AtomicUsize::new(0);

    let wait_round = |round: usize| {
        let deadline = Instant::now() + Duration::from_secs(5);
        while observed.load(Ordering::Acquire) < round {
            assert!(Instant::now() < deadline, "consumer stalled at round {round}");
            std::thread::yield_now();
        }
    };

    std::thread::scope(|scope| {
        let posted_ref = &posted;
        scope.spawn(move || {
            for round in 1..=ROUNDS {
                // Post then notify (AGENTS.md §11).
                posted_ref.store(round, Ordering::Release);
                notify(&kq_dup);
                wait_round(round);
            }
        });

        let mut events = VecDeque::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut seen = 0_usize;
        while seen < ROUNDS {
            // Reset/drain notifier before checking posted state.
            driver.poll(&mut events, Wait::Yes).expect("poll");
            let current = posted.load(Ordering::Acquire);
            if current > seen {
                seen = current;
                observed.store(seen, Ordering::Release);
            }
            assert!(Instant::now() < deadline, "lost wakeup after round {seen}");
        }
    });
    Ok(())
}

#[cfg(target_os = "macos")]
#[path = "../../macos/sys/kqueue.rs"]
mod macos;
