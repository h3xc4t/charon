//! `SerialControl` on Unix pseudoterminals, run inline, and stream `Read`
//! and `Write` on the same pairs.

use super::*;
use crate::op::{
    DataBits, FailureEffect, FlowControl, Parity, SerialAccess, SerialConfig, SerialControl,
    SerialEvents, SerialQueue, StopBits,
};
use alloc::ffi::CString;
use core::num::NonZeroU32;
use rustix::fs::{Mode, OFlags};
use rustix::pty::{OpenptFlags, grantpt, openpt, unlockpt};
use rustix::termios::{ControlModes, LocalModes, tcgetattr};
#[cfg(target_os = "linux")]
use std::fs::{File, OpenOptions};
use std::os::fd::AsFd;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd as _;

/// Every primary, with `Inline` active: it runs `SerialControl`.
fn with_inline() -> Vec<BackendMask> {
    ALL.iter().map(|backends| backends.union(BackendMask::INLINE)).collect()
}

/// A pseudoterminal: the controller, the device and the device's path.
/// The device is opened as a serial port should be: without becoming the
/// controlling terminal and without waiting for carrier.
pub(in crate::engine) fn pty() -> (OwnedFd, OwnedFd, CString) {
    let controller = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).expect("openpt");
    grantpt(&controller).expect("grantpt");
    unlockpt(&controller).expect("unlockpt");
    let path = device_path(&controller);
    let device = open_device(&path).expect("open device");
    #[cfg(target_os = "illumos")]
    make_terminal(&device);
    (controller, device, path)
}

/// Pushes the STREAMS modules that make a pseudoterminal device a terminal.
#[cfg(target_os = "illumos")]
fn make_terminal(device: &OwnedFd) {
    use std::os::fd::AsRawFd as _;
    for module in [c"ptem", c"ldterm"] {
        // SAFETY: the module's name is a C string that outlives the call.
        let pushed = unsafe { libc::ioctl(device.as_raw_fd(), libc::I_PUSH, module.as_ptr()) };
        assert_eq!(pushed, 0, "{module:?}: {}", std::io::Error::last_os_error());
    }
}

/// The device's path. rustix offers `ptsname_r` where the system has it.
#[cfg(any(
    target_vendor = "apple",
    target_os = "linux",
    target_os = "freebsd",
    target_os = "illumos"
))]
fn device_path(controller: &OwnedFd) -> CString {
    rustix::pty::ptsname(controller, Vec::new()).expect("ptsname")
}

/// The device's path from `ptsname(3)`, whose buffer the process shares:
/// calls are serialized and the name copied before the next.
#[cfg(not(any(
    target_vendor = "apple",
    target_os = "linux",
    target_os = "freebsd",
    target_os = "illumos"
)))]
fn device_path(controller: &OwnedFd) -> CString {
    use std::os::fd::AsRawFd as _;
    static PTSNAME: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _serial = PTSNAME.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    // SAFETY: `controller` is an open pseudoterminal controller; the lock
    // keeps every other `ptsname` call in this process out until the name
    // is copied.
    let name = unsafe { libc::ptsname(controller.as_raw_fd()) };
    assert!(!name.is_null(), "ptsname");
    // SAFETY: a non-null `ptsname` result is a NUL-terminated string that
    // stays valid until the next call, which the lock holds off.
    unsafe { core::ffi::CStr::from_ptr(name) }.to_owned()
}

fn open_device(path: &CString) -> rustix::io::Result<OwnedFd> {
    rustix::fs::open(
        path.as_c_str(),
        OFlags::RDWR | OFlags::NOCTTY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

const fn config(
    baud: u32,
    data_bits: DataBits,
    parity: Parity,
    stop_bits: StopBits,
) -> SerialConfig {
    SerialConfig {
        baud: NonZeroU32::new(baud).expect("nonzero"),
        data_bits,
        parity,
        stop_bits,
        flow: FlowControl::None,
    }
}

const PLAIN: SerialConfig = config(9600, DataBits::Eight, Parity::None, StopBits::One);

/// Settings a pseudoterminal accepts but does not apply: a Linux one keeps
/// `CS8` without parity, and a FreeBSD one keeps 115200 for faster rates.
/// The other systems apply every setting the tests ask for.
const UNAPPLIED: Option<SerialConfig> = if cfg!(target_os = "linux") {
    Some(config(9600, DataBits::Five, Parity::Odd, StopBits::Two))
} else if cfg!(target_os = "freebsd") {
    Some(config(230_400, DataBits::Eight, Parity::None, StopBits::One))
} else {
    None
};

fn control<'e>(
    engine: &mut Engine<'e, Heap>,
    target: TargetDescriptor<'e, '_>,
    control: SerialControl,
) -> TerminalOutcome {
    let _ticket = engine.submit(SyscallOp::SerialControl { target, control }).expect("submit");
    let done = only(engine);
    assert!(matches!(done.done, Done::SerialControl), "{:?}", done.done);
    done.outcome
}

#[test]
fn configure_applies_raw_mode_and_settings() {
    each(&with_inline(), |engine| {
        let (_controller, device, _path) = pty();
        let seven_even = SerialConfig {
            flow: FlowControl::Software,
            ..config(19_200, DataBits::Seven, Parity::Even, StopBits::Two)
        };
        let wanted = if cfg!(target_os = "linux") { PLAIN } else { seven_even };
        assert_eq!(
            control(engine, device.as_fd().into(), SerialControl::Configure(wanted)),
            TerminalOutcome::Completed(0)
        );
        let applied = tcgetattr(&device).expect("tcgetattr");
        assert_eq!(applied.output_speed(), wanted.baud.get());
        assert_eq!(applied.input_speed(), wanted.baud.get());
        assert!(!applied.local_modes.intersects(LocalModes::ICANON | LocalModes::ECHO), "raw");
        if wanted == seven_even {
            let modes = applied.control_modes;
            assert_eq!(modes & ControlModes::CSIZE, ControlModes::CS7);
            assert!(modes.contains(ControlModes::PARENB | ControlModes::CSTOPB));
            assert!(!modes.contains(ControlModes::PARODD));
        }
    });
}

/// Settings the driver ignores fail with no effect: the previous settings
/// are back.
#[test]
fn unapplied_settings_roll_back() {
    let Some(unapplied) = UNAPPLIED else { return };
    each(&with_inline(), |engine| {
        let (_controller, device, _path) = pty();
        assert_eq!(
            control(engine, device.as_fd().into(), SerialControl::Configure(PLAIN)),
            TerminalOutcome::Completed(0)
        );
        let before = tcgetattr(&device).expect("before");
        assert_failed(
            control(engine, device.as_fd().into(), SerialControl::Configure(unapplied)),
            ErrorKind::Unsupported,
        );
        let after = tcgetattr(&device).expect("after");
        assert_eq!(after.output_speed(), before.output_speed());
        assert_eq!(after.control_modes, before.control_modes);
        assert_eq!(after.input_modes, before.input_modes);
        assert_eq!(after.local_modes, before.local_modes);
    });
}

#[test]
fn discard_drops_unread_input() {
    each(&with_inline(), |engine| {
        let (controller, device, _path) = pty();
        assert_eq!(
            control(engine, device.as_fd().into(), SerialControl::Configure(PLAIN)),
            TerminalOutcome::Completed(0)
        );
        rustix::io::write(&controller, b"abc").expect("write");
        let mut ready = [rustix::event::PollFd::new(&device, rustix::event::PollFlags::IN)];
        let timeout = rustix::event::Timespec { tv_sec: 5, tv_nsec: 0 };
        assert_eq!(rustix::event::poll(&mut ready, Some(&timeout)).expect("poll"), 1);
        assert_eq!(
            control(engine, device.as_fd().into(), SerialControl::Discard(SerialQueue::Input)),
            TerminalOutcome::Completed(0)
        );
        let mut byte = [0; 1];
        assert_eq!(rustix::io::read(&device, &mut byte), Err(rustix::io::Errno::AGAIN));
        for queue in [SerialQueue::Output, SerialQueue::Both] {
            assert_eq!(
                control(engine, device.as_fd().into(), SerialControl::Discard(queue)),
                TerminalOutcome::Completed(0)
            );
        }
    });
}

/// `TIOCEXCL` refuses later opens with `EBUSY` until `TIOCNXCL`. macOS
/// accepts it on a pseudoterminal without refusing opens, and illumos
/// refuses the request with `EINVAL`.
#[test]
fn exclusive_access_refuses_other_opens() {
    each(&with_inline(), |engine| {
        let (_controller, device, path) = pty();
        let exclusive =
            control(engine, device.as_fd().into(), SerialControl::Access(SerialAccess::Exclusive));
        if cfg!(any(target_os = "illumos", target_os = "solaris")) {
            assert_failed(exclusive, ErrorKind::InvalidInput);
            return;
        }
        assert_eq!(exclusive, TerminalOutcome::Completed(0));
        let second = open_device(&path);
        if cfg!(target_vendor = "apple") {
            drop(second.expect("macOS does not enforce TIOCEXCL on a pseudoterminal"));
        } else {
            // SAFETY: `geteuid` takes no pointers and always succeeds.
            let superuser = unsafe { libc::geteuid() == 0 };
            // The superuser can still open an exclusive device.
            assert!(superuser || second.err() == Some(rustix::io::Errno::BUSY));
        }
        assert_eq!(
            control(engine, device.as_fd().into(), SerialControl::Access(SerialAccess::Shared)),
            TerminalOutcome::Completed(0)
        );
        drop(open_device(&path).expect("shared again"));
    });
}

/// Bytes cross the pair through `Write` and `Read` on a readiness or
/// completion primary; a write larger than the line's buffer completes
/// short; and a closed controller reads as end of file on the device, or
/// on FreeBSD and NetBSD refuses the read at submission, or on NetBSD and
/// OpenBSD may leave it waiting until cancelled. The
/// pool refuses terminal transfers, which wait on the other side (P8).
#[cfg(any(target_os = "linux", kqueue))]
#[test]
fn transfers_complete_short_and_end_at_hangup() {
    let pollers: Vec<_> =
        POLLERS.iter().map(|backends| backends.union(BackendMask::INLINE)).collect();
    each(&pollers, |engine| {
        let (controller, device, _path) = pty();
        if engine.active_backends().intersects(POLL_LIKE) {
            for end in [controller.as_fd(), device.as_fd()] {
                rustix::io::ioctl_fionbio(end, true).expect("nonblocking");
            }
        }
        assert_eq!(
            control(engine, device.as_fd().into(), SerialControl::Configure(PLAIN)),
            TerminalOutcome::Completed(0)
        );
        let write = SyscallOp::Write {
            target: controller.as_fd().into(),
            buf: filled(b"ping"),
            offset: None,
        };
        let _ticket = engine.submit(write).expect("write");
        // macOS reports no write space for a controller, so kqueue writes
        // to a blocking one a byte at a time.
        let TerminalOutcome::Completed(sent) = only(engine).outcome else { panic!("a write") };
        assert!((1..=4).contains(&sent), "{sent}");
        let _ticket = engine.submit(read_op(device.as_fd().into(), 16)).expect("read");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(sent));
        let Done::Read(buf) = done.done else { panic!("a read, got {:?}", done.done) };
        assert_eq!(buf.as_slice(), &b"ping"[..usize_from(sent)]);

        let large = vec![b'z'; 1 << 20];
        let write =
            SyscallOp::Write { target: device.as_fd().into(), buf: filled(&large), offset: None };
        let _ticket = engine.submit(write).expect("large write");
        let done = only(engine);
        core::assert_matches!(
            done.outcome,
            TerminalOutcome::Completed(n) if n > 0 && usize_from(n) < large.len(),
            "a short write"
        );

        drop(controller);
        match engine.submit(read_op(device.as_fd().into(), 16)) {
            // kqueue may report nothing at hangup there: the read waits
            // until cancelled.
            Ok(read) if cfg!(any(target_os = "netbsd", target_os = "openbsd")) => {
                let timer = engine
                    .submit(SyscallOp::Timeout { duration: Duration::from_millis(200) })
                    .expect("timer");
                let first = only(engine);
                if first.cookie == timer.cookie() {
                    let _canceling = engine.cancel(read);
                    core::assert_matches!(only(engine).outcome, TerminalOutcome::Canceled(_));
                } else {
                    assert_eq!(first.outcome, TerminalOutcome::Completed(0));
                    assert_eq!(only(engine).cookie, timer.cookie());
                }
            }
            Ok(_ticket) => assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0)),
            // kqueue will not register a revoked device: FreeBSD says
            // `ENXIO`, NetBSD `ENOENT`.
            Err(rejected) if cfg!(any(target_os = "freebsd", target_os = "netbsd")) => {
                let refused = if cfg!(target_os = "freebsd") {
                    rustix::io::Errno::NXIO
                } else {
                    rustix::io::Errno::NOENT
                };
                assert_eq!(rejected.error.os_code(), refused.raw_os_error());
                core::assert_matches!(rejected.op, SyscallOp::Read { .. });
            }
            Err(rejected) => panic!("read at hangup: {:?}", rejected.error),
        }
    });
}

/// A registered device is controlled through its id; a stale id is refused.
#[test]
fn registered_devices_are_controlled_by_id() {
    each(&with_inline(), |engine| {
        let (_controller, device, _path) = pty();
        let id = engine.register(device).expect("register").id();
        let configure = SerialControl::Configure(PLAIN);
        assert_eq!(control(engine, id.into(), configure), TerminalOutcome::Completed(0));
        drop(engine.unregister(id).expect("unregister"));
        let rejected = engine
            .submit(SyscallOp::SerialControl { target: id.into(), control: configure })
            .expect_err("stale id");
        assert_eq!(rejected.error.kind(), ErrorKind::BadDescriptor);
        core::assert_matches!(rejected.op, SyscallOp::SerialControl { .. });
    });
}

/// Without `Inline` nothing runs it: refused intact. The pool refuses
/// terminal transfers (P8). A descriptor that is not a terminal fails with
/// no effect.
#[test]
fn refusals_leave_the_device_untouched() {
    each(&ALL, |engine| {
        assert!(!engine.supports(SyscallOpKind::SerialControl));
        let (_controller, device, _path) = pty();
        let rejected = engine
            .submit(SyscallOp::SerialControl {
                target: device.as_fd().into(),
                control: SerialControl::Configure(PLAIN),
            })
            .expect_err("no inline");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(rejected.op, SyscallOp::SerialControl { .. });
    });
    each(&[POOL.union(BackendMask::INLINE)], |engine| {
        let (_controller, device, _path) = pty();
        let write =
            SyscallOp::Write { target: device.as_fd().into(), buf: filled(b"x"), offset: None };
        let rejected = engine.submit(write).expect_err("the pool does not wait on a terminal");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        let rejected = engine.submit(read_op(device.as_fd().into(), 1)).expect_err("nor read one");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
    });
    each(&with_inline(), |engine| {
        let file = scratch_file();
        let outcome = control(engine, file.as_fd().into(), SerialControl::Configure(PLAIN));
        core::assert_matches!(
            outcome,
            TerminalOutcome::Failed { effect: FailureEffect::NoEffect, .. },
            "not a terminal"
        );
    });
}

/// One worker of the engine's own, allowed to wait.
fn waiting_pool(test: impl FnOnce(&mut Engine<'_, Heap>)) {
    let config = super::config(POOL).with_workers(1).with_quirks(Quirks::POOL_MAY_WAIT);
    Engine::scope(&PCB, &config, test).expect("engine");
}

/// A drain ends once the controller has read what the device wrote. A Linux
/// pseudoterminal has no output queue of its own, so there it ends at once.
#[test]
fn a_drain_waits_for_the_output() {
    waiting_pool(|engine| {
        assert!(engine.supports(SyscallOpKind::SerialDrain));
        let (controller, device, _path) = pty();
        let mut raw = tcgetattr(&device).expect("tcgetattr");
        raw.make_raw();
        rustix::termios::tcsetattr(&device, rustix::termios::OptionalActions::Now, &raw)
            .expect("raw mode");
        assert_eq!(rustix::io::write(&device, &[7; 100]), Ok(100));
        let ticket =
            engine.submit(SyscallOp::SerialDrain { target: device.as_fd().into() }).expect("drain");
        thread::sleep(Duration::from_millis(50));
        if cfg!(kqueue) {
            assert!(engine.reap().is_none(), "the controller has read nothing");
        }
        let mut read = 0;
        while read < 100 {
            read += rustix::io::read(&controller, &mut [0; 128]).expect("read");
        }
        let done = only(engine);
        assert_eq!((done.cookie, done.outcome), (ticket.cookie(), TerminalOutcome::Completed(0)));
        core::assert_matches!(done.done, Done::SerialDrain);
    });
}

#[test]
fn a_drain_needs_its_opt_in_and_a_terminal() {
    let (_controller, device, _path) = pty();
    each(&with_inline(), |engine| {
        assert!(!engine.supports(SyscallOpKind::SerialDrain));
        let refused = engine
            .submit(SyscallOp::SerialDrain { target: device.as_fd().into() })
            .expect_err("a drain may wait");
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(refused.op, SyscallOp::SerialDrain { .. });
    });
    waiting_pool(|engine| {
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let _ticket =
            engine.submit(SyscallOp::SerialDrain { target: reader.as_fd().into() }).expect("drain");
        let TerminalOutcome::Failed { error, effect } = only(engine).outcome else {
            panic!("a pipe is no terminal")
        };
        // An illumos pipe is a stream, which refuses the request itself.
        let not_a_terminal = if cfg!(target_os = "illumos") { libc::EINVAL } else { libc::ENOTTY };
        assert_eq!((error.os_code(), effect), (not_a_terminal, FailureEffect::NoEffect));
    });
}

/// A device held back by its unread output: raw, so that nothing is echoed.
#[cfg(kqueue)]
fn held_back() -> (OwnedFd, OwnedFd) {
    let (controller, device, _path) = pty();
    let mut raw = tcgetattr(&device).expect("tcgetattr");
    raw.make_raw();
    rustix::termios::tcsetattr(&device, rustix::termios::OptionalActions::Now, &raw)
        .expect("raw mode");
    assert_eq!(rustix::io::write(&device, &[7; 100]), Ok(100));
    (controller, device)
}

/// Cancelling withdraws a queued drain only: a started one keeps its worker
/// until the output is gone, and reports its own result.
#[cfg(kqueue)]
#[test]
fn a_started_drain_ignores_cancellation() {
    let (controller, device) = held_back();
    waiting_pool(|engine| {
        let id = engine.register(device).expect("register").id();
        let first = engine.submit(SyscallOp::SerialDrain { target: id.into() }).expect("drain");
        let started = Instant::now();
        while !engine.pool.as_ref().expect("pool").running(first.cookie()) {
            assert!(started.elapsed() < Duration::from_secs(5));
            thread::yield_now();
        }
        let second = engine.submit(SyscallOp::SerialDrain { target: id.into() }).expect("queued");
        let (first_cookie, second_cookie) = (first.cookie(), second.cookie());
        let _canceling = engine.cancel(second);
        let _canceling = engine.cancel(first);
        assert!(rustix::io::read(&controller, &mut [0; 128]).expect("read") > 0);
        let done = only(engine);
        assert_eq!((done.cookie, done.outcome), (first_cookie, TerminalOutcome::Completed(0)));
        let done = only(engine);
        assert_eq!(done.cookie, second_cookie);
        assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));

        drop(engine.unregister(id).expect("unregister"));
        let stale =
            engine.submit(SyscallOp::SerialDrain { target: id.into() }).expect_err("stale id");
        assert_eq!(stale.error.kind(), ErrorKind::BadDescriptor);
    });
}

/// Leaving the scope waits for a started drain.
#[cfg(kqueue)]
#[test]
fn teardown_waits_for_a_started_drain() {
    let (controller, device) = held_back();
    let read = AtomicBool::new(false);
    thread::scope(|scope| {
        let (send, receive) = std::sync::mpsc::channel::<()>();
        scope.spawn(|| {
            let receive = receive;
            receive.recv_timeout(Duration::from_secs(10)).ok();
            thread::sleep(Duration::from_millis(50));
            read.store(true, Ordering::Release);
            rustix::io::read(&controller, &mut [0; 128]).expect("read");
        });
        waiting_pool(|engine| {
            let drain = engine
                .submit(SyscallOp::SerialDrain { target: device.as_fd().into() })
                .expect("drain");
            let started = Instant::now();
            while !engine.pool.as_ref().expect("pool").running(drain.cookie()) {
                assert!(started.elapsed() < Duration::from_secs(5));
                thread::yield_now();
            }
            send.send(()).expect("release");
        });
        assert!(read.load(Ordering::Acquire), "teardown waited");
    });
}

/// `TIOCM_LOOP` of `asm/termios.h`.
#[cfg(target_os = "linux")]
const LOOP: libc::c_int = 0x8000;
/// `TIOCM_OUT1`, likewise.
#[cfg(target_os = "linux")]
const OUT1: libc::c_int = 0x2000;

/// Set or clear modem lines of `device`.
#[cfg(target_os = "linux")]
fn lines(device: &File, request: libc::Ioctl, lines: libc::c_int) {
    // SAFETY: the request reads one integer.
    let result = unsafe { libc::ioctl(device.as_raw_fd(), request, &raw const lines) };
    assert_eq!(result, 0, "{:?}", std::io::Error::last_os_error());
}

/// `CHARON_MODEM` names an unused UART that can loop its lines back inside
/// (`TIOCM_LOOP`), so that RTS moves CTS, DTR moves DSR and OUT1 moves the carrier.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires CHARON_MODEM=<a UART with a loopback mode>"]
fn modem_line_waits_report_the_line_that_changed() {
    use std::os::unix::fs::OpenOptionsExt as _;

    let path = std::env::var("CHARON_MODEM").expect("CHARON_MODEM");
    let device = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
        .open(path)
        .expect("device");
    lines(&device, libc::TIOCMSET, LOOP);
    let all = SerialEvents::CTS | SerialEvents::DSR | SerialEvents::CARRIER | SerialEvents::RING;
    waiting_pool(|engine| {
        assert!(engine.supports(SyscallOpKind::SerialWait));
        for (line, event) in [
            (libc::TIOCM_RTS, SerialEvents::CTS),
            (libc::TIOCM_DTR, SerialEvents::DSR),
            (OUT1, SerialEvents::CARRIER),
        ] {
            for (request, events) in [(libc::TIOCMBIS, all), (libc::TIOCMBIC, event)] {
                let wait = SyscallOp::SerialWait { target: device.as_fd().into(), events };
                let _t = engine.submit(wait).expect("wait");
                thread::sleep(Duration::from_millis(100));
                assert!(engine.reap().is_none(), "no line changed yet");
                lines(&device, request, line);
                let done = only(engine);
                assert_eq!(done.outcome, TerminalOutcome::Completed(event.bits()));
                core::assert_matches!(done.done, Done::SerialWait(Some(seen)) if seen == event);
            }
        }
        // A change of another line does not end the wait.
        let events = SerialEvents::DSR;
        let _t = engine
            .submit(SyscallOp::SerialWait { target: device.as_fd().into(), events })
            .expect("wait");
        thread::sleep(Duration::from_millis(100));
        lines(&device, libc::TIOCMBIS, libc::TIOCM_RTS);
        thread::sleep(Duration::from_millis(100));
        assert!(engine.reap().is_none(), "CTS is not DSR");
        lines(&device, libc::TIOCMBIS, libc::TIOCM_DTR);
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(events.bits()));
        lines(&device, libc::TIOCMBIC, libc::TIOCM_RTS | libc::TIOCM_DTR);
    });
    lines(&device, libc::TIOCMSET, libc::TIOCM_RTS | libc::TIOCM_DTR);
}

const fn wait_op<'e, 'fd>(
    target: TargetDescriptor<'e, 'fd>,
    events: SerialEvents,
) -> SyscallOp<'e, 'fd, Heap> {
    SyscallOp::SerialWait { target, events }
}

#[test]
fn a_line_wait_needs_its_opt_in_and_modem_lines() {
    let (_controller, device, _path) = pty();
    each(&with_inline(), |engine| {
        assert!(!engine.supports(SyscallOpKind::SerialWait));
        let refused = engine
            .submit(wait_op(device.as_fd().into(), SerialEvents::CTS))
            .expect_err("a wait may last");
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(refused.op, SyscallOp::SerialWait { .. });
    });
    waiting_pool(|engine| {
        if !cfg!(target_os = "linux") {
            assert!(!engine.supports(SyscallOpKind::SerialWait));
            engine
                .submit(wait_op(device.as_fd().into(), SerialEvents::CTS))
                .expect_err("no such wait here");
            return;
        }
        let refused = engine
            .submit(wait_op(device.as_fd().into(), SerialEvents::empty()))
            .expect_err("no event");
        assert_eq!(refused.error.kind(), ErrorKind::InvalidInput);
        for events in [SerialEvents::INPUT, SerialEvents::CTS | SerialEvents::BREAK] {
            let refused =
                engine.submit(wait_op(device.as_fd().into(), events)).expect_err("no modem line");
            assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
        }
        let _t = engine.submit(wait_op(device.as_fd().into(), SerialEvents::CTS)).expect("wait");
        let TerminalOutcome::Failed { error, effect } = only(engine).outcome else {
            panic!("a pseudoterminal has no modem lines")
        };
        assert_eq!((error.os_code(), effect), (libc::ENOTTY, FailureEffect::NoEffect));
    });
}
