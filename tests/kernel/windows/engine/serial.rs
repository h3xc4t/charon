//! Communication ports: controls on `Inline`, transfers on the port driver.

use core::num::NonZeroU32;
use core::time::Duration;
use std::os::windows::io::{AsHandle as _, AsRawHandle as _};
use std::time::Instant;

use windows_sys::Win32::Devices::Communication::{
    DCB, EscapeCommFunction, GetCommState, SETXOFF, SETXON,
};

use super::*;
use crate::op::{
    DataBits, FlowControl, Parity, SerialAccess, SerialConfig, SerialControl, SerialEvents,
    SerialQueue, StopBits,
};

fn dcb(port: &File) -> DCB {
    let mut dcb = DCB::default();
    // SAFETY: the handle is open for the call, and `dcb` is writable.
    assert_ne!(unsafe { GetCommState(port.as_raw_handle(), &raw mut dcb) }, 0);
    dcb
}

const fn config(baud: u32) -> SerialConfig {
    SerialConfig {
        baud: NonZeroU32::new(baud).expect("nonzero"),
        data_bits: DataBits::Eight,
        parity: Parity::None,
        stop_bits: StopBits::One,
        flow: FlowControl::None,
    }
}

/// A device that is no communication port fails with nothing done, and a
/// file, a borrowed handle and shared access come back intact.
#[test]
fn serial_controls_need_a_port() {
    each(&with_inline(), |engine| {
        assert!(engine.supports(SyscallOpKind::SerialControl));
        let nul = OpenOptions::new()
            .access_mode(GENERIC_READ | GENERIC_WRITE)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .open("NUL")
            .expect("NUL");
        let borrowed = nul.try_clone().expect("clone");
        let nul = engine.register(nul).expect("register").id();
        let file = engine.register(scratch_file("serial", 0)).expect("register").id();
        for control in [
            SerialControl::Configure(config(9600)),
            SerialControl::Discard(SerialQueue::Both),
            SerialControl::Access(SerialAccess::Exclusive),
        ] {
            let _t = engine
                .submit(SyscallOp::SerialControl { target: nul.into(), control })
                .expect("submit");
            let done = engine.reap().expect("finished during submit");
            core::assert_matches!(done.done, Done::SerialControl);
            core::assert_matches!(
                done.outcome,
                TerminalOutcome::Failed { effect: FailureEffect::NoEffect, .. }
            );
        }
        let control = SerialControl::Access(SerialAccess::Shared);
        let shared = SyscallOp::SerialControl { target: nul.into(), control };
        let rejected = engine.submit(shared).expect_err("always exclusive");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        let control = SerialControl::Discard(SerialQueue::Both);
        let borrowed = SyscallOp::SerialControl { target: borrowed.as_handle().into(), control };
        let rejected = engine.submit(borrowed).expect_err("borrowed");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
        let _t = engine
            .submit(SyscallOp::SerialControl { target: file.into(), control })
            .expect("submit");
        assert!(only(engine).outcome.to_result().is_err(), "a file has no line");
    });
}

/// The outcome of `control`, which finishes during `submit`.
fn run<'e>(
    engine: &mut Engine<'e, Heap>,
    port: ResourceId<'e>,
    control: SerialControl,
) -> TerminalOutcome {
    let _t =
        engine.submit(SyscallOp::SerialControl { target: port.into(), control }).expect("submit");
    engine.reap().expect("finished during submit").outcome
}

/// `CHARON_TEST_SERIAL` names a port nobody uses, whose other end sends
/// back what it receives.
#[test]
#[ignore = "needs a communication port with an echoing peer"]
fn serial_ports_are_configured_and_transfer() {
    let name = std::env::var("CHARON_TEST_SERIAL").expect("CHARON_TEST_SERIAL");
    let path = format!(r"\\.\{name}");
    let open = |flags| {
        OpenOptions::new()
            .access_mode(GENERIC_READ | GENERIC_WRITE)
            .share_mode(0)
            .custom_flags(flags)
            .open(&path)
    };
    each(&with_inline(), |engine| {
        let port = open(FILE_FLAG_OVERLAPPED).expect("port");
        assert!(open(FILE_FLAG_OVERLAPPED).is_err(), "one handle at a time");
        let probe = port.try_clone().expect("clone");
        let id = engine.register(port).expect("register").id();
        let odd = SerialConfig {
            data_bits: DataBits::Seven,
            parity: Parity::Odd,
            stop_bits: StopBits::Two,
            flow: FlowControl::Hardware,
            ..config(9600)
        };
        let done = run(engine, id, SerialControl::Configure(odd));
        assert_eq!(done, TerminalOutcome::Completed(0));
        let now = dcb(&probe);
        assert_eq!((now.BaudRate, now.ByteSize, now.Parity, now.StopBits), (9600, 7, 1, 2));
        // Refused by the driver, with the settings before it left in place.
        let refused = SerialConfig { data_bits: DataBits::Five, baud: odd.baud, ..odd };
        core::assert_matches!(
            run(engine, id, SerialControl::Configure(refused)),
            TerminalOutcome::Failed { effect: FailureEffect::NoEffect, .. }
        );
        let now = dcb(&probe);
        assert_eq!((now.BaudRate, now.ByteSize, now.Parity, now.StopBits), (9600, 7, 1, 2));
        for action in [
            SerialControl::Configure(config(115_200)),
            SerialControl::Discard(SerialQueue::Input),
            SerialControl::Discard(SerialQueue::Output),
            SerialControl::Discard(SerialQueue::Both),
            SerialControl::Access(SerialAccess::Exclusive),
        ] {
            assert_eq!(run(engine, id, action), TerminalOutcome::Completed(0), "{action:?}");
        }
        assert_eq!((dcb(&probe).BaudRate, dcb(&probe).ByteSize), (115_200, 8));
        drop(probe);

        let read = || SyscallOp::Read {
            target: id.into(),
            buf: IoBuf::try_heap(64).expect("heap"),
            offset: None,
        };
        let mut send = IoBuf::try_heap(4).expect("heap");
        send.fill_from(b"ping");
        let write = SyscallOp::Write { target: id.into(), buf: send, offset: None };
        if !engine.active.contains(BackendMask::WIN_IOCP) {
            engine.submit(write).expect_err("the pool moves no serial data");
            return;
        }
        let _t = engine.submit(write).expect("write");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
        // A read ends with the bytes there are, not with a full buffer.
        let started = Instant::now();
        let mut got = Vec::new();
        while got.len() < 4 {
            let _t = engine.submit(read()).expect("read");
            let done = only(engine);
            core::assert_matches!(done.outcome, TerminalOutcome::Completed(1..=4));
            let Done::Read(buf) = done.done else { panic!("{:?}", done.done) };
            got.extend_from_slice(buf.as_slice());
        }
        assert_eq!(got, b"ping");
        assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());

        // A control does not wait for a pending read, which cancel ends.
        let ticket = engine.submit(read()).expect("read");
        assert!(engine.reap().is_none(), "nothing to read");
        let done = run(engine, id, SerialControl::Configure(config(57_600)));
        assert_eq!(done, TerminalOutcome::Completed(0));
        let _canceling = engine.cancel(ticket);
        core::assert_matches!(only(engine).outcome, TerminalOutcome::Canceled(_));
        // Teardown ends one nobody cancelled.
        let _t = engine.submit(read()).expect("read");
    });
    each(&with_inline(), |engine| {
        let port = engine.register(open(0).expect("port reopened")).expect("register").id();
        let control = SerialControl::Discard(SerialQueue::Both);
        let rejected = engine
            .submit(SyscallOp::SerialControl { target: port.into(), control })
            .expect_err("synchronous");
        assert_eq!(rejected.error.kind(), ErrorKind::Unsupported);
    });
}

/// Run `test` on each primary with workers that may wait.
fn waiting(test: impl Fn(&mut Engine<'_, Heap>)) {
    for backends in with_inline() {
        let config = super::config(backends).with_quirks(Quirks::POOL_MAY_WAIT);
        Engine::scope(&PCB, &config, &test).expect("engine");
    }
}

#[test]
fn a_drain_needs_its_opt_in_and_a_port() {
    let file = scratch_file("drain", 0);
    each(&with_inline(), |engine| {
        assert!(!engine.supports(SyscallOpKind::SerialDrain));
        let refused = engine
            .submit(SyscallOp::SerialDrain { target: file.as_handle().into() })
            .expect_err("a drain may wait");
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(refused.op, SyscallOp::SerialDrain { .. });
    });
    waiting(|engine| {
        assert!(engine.supports(SyscallOpKind::SerialDrain));
        let _t = engine
            .submit(SyscallOp::SerialDrain { target: file.as_handle().into() })
            .expect("drain");
        core::assert_matches!(
            only(engine).outcome,
            TerminalOutcome::Failed { effect: FailureEffect::NoEffect, .. }
        );
    });
}

/// While the line is held up, a drain waits with the write before it. It ends once the line
/// goes on, and at once if nothing waits to be sent.
#[test]
#[ignore = "needs a communication port"]
fn a_drain_waits_for_the_line() {
    let name = std::env::var("CHARON_TEST_SERIAL").expect("CHARON_TEST_SERIAL");
    waiting(|engine| {
        if !engine.active.contains(BackendMask::WIN_IOCP) {
            return;
        }
        let port = OpenOptions::new()
            .access_mode(GENERIC_READ | GENERIC_WRITE)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .open(format!(r"\\.\{name}"))
            .expect("port");
        let line = port.try_clone().expect("clone");
        // SAFETY: the handle is open for the call.
        let escape = |function| unsafe { EscapeCommFunction(line.as_raw_handle(), function) };
        let id = engine.register(port).expect("register").id();
        let done = run(engine, id, SerialControl::Configure(config(115_200)));
        assert_eq!(done, TerminalOutcome::Completed(0));
        let drain = || SyscallOp::SerialDrain { target: id.into() };
        let _t = engine.submit(drain()).expect("drain");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));

        // As if the peer had sent XOFF.
        assert_ne!(escape(SETXOFF), 0);
        let mut bytes = IoBuf::try_heap(100).expect("heap");
        bytes.fill_from(&[0x55; 100]);
        let write = SyscallOp::Write { target: id.into(), buf: bytes, offset: None };
        let _t = engine.submit(write).expect("write");
        let _t = engine.submit(drain()).expect("drain");
        thread::sleep(Duration::from_millis(300));
        assert!(engine.reap().is_none(), "the line is held up");
        assert_ne!(escape(SETXON), 0);
        let mut outcomes = [None; 2];
        for _ in 0..2 {
            let done = only(engine);
            let at = usize::from(matches!(done.done, Done::SerialDrain));
            outcomes[at] = Some(done.outcome);
        }
        let done = [TerminalOutcome::Completed(100), TerminalOutcome::Completed(0)];
        assert_eq!(outcomes, done.map(Some));
    });
}

/// What a wait reports, or `None` for the write of four bytes beside it.
fn events_of(done: &Completion<Heap>) -> Option<SerialEvents> {
    let Done::SerialWait(events) = done.done else {
        assert_eq!(done.outcome, TerminalOutcome::Completed(4));
        return None;
    };
    events
}

/// `CHARON_TEST_SERIAL` as for [`serial_ports_are_configured_and_transfer`].
#[test]
#[ignore = "needs a communication port with an echoing peer"]
fn serial_waits_report_line_events() {
    let name = std::env::var("CHARON_TEST_SERIAL").expect("CHARON_TEST_SERIAL");
    each(&with_inline(), |engine| {
        let port = OpenOptions::new()
            .access_mode(GENERIC_READ | GENERIC_WRITE)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .open(format!(r"\\.\{name}"))
            .expect("port");
        let id = engine.register(port).expect("register").id();
        let wait = |events| SyscallOp::SerialWait { target: id.into(), events };
        if !engine.active.contains(BackendMask::WIN_IOCP) {
            assert!(!engine.supports(SyscallOpKind::SerialWait));
            engine.submit(wait(SerialEvents::INPUT)).expect_err("the pool waits for no event");
            return;
        }
        let rejected = engine.submit(wait(SerialEvents::empty())).expect_err("no event");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        let done = run(engine, id, SerialControl::Configure(config(115_200)));
        assert_eq!(done, TerminalOutcome::Completed(0));
        let write = || {
            let mut bytes = IoBuf::try_heap(4).expect("heap");
            bytes.fill_from(b"ping");
            SyscallOp::Write { target: id.into(), buf: bytes, offset: None }
        };
        let both = |engine: &mut Engine<'_, Heap>| {
            // The write and the wait can end in either order.
            [only(engine), only(engine)].iter().find_map(events_of)
        };
        for events in [SerialEvents::OUTPUT_EMPTY, SerialEvents::INPUT] {
            let _t = engine.submit(wait(events)).expect("wait");
            thread::sleep(Duration::from_millis(50));
            assert!(engine.reap().is_none(), "nothing happened yet");
            let _t = engine.submit(write()).expect("write");
            assert_eq!(both(engine), Some(events));
            // The echo must not count for the next wait.
            thread::sleep(Duration::from_millis(100));
        }
        // The port remembers what happens while nobody waits.
        let _t = engine.submit(write()).expect("write");
        assert_eq!(only(engine).outcome, TerminalOutcome::Completed(4));
        thread::sleep(Duration::from_millis(100));
        let _t = engine.submit(wait(SerialEvents::INPUT)).expect("wait");
        core::assert_matches!(only(engine).done, Done::SerialWait(Some(SerialEvents::INPUT)));

        // One wait at a time. Another for the same event fails, one for others ends the first.
        let _t = engine.submit(wait(SerialEvents::BREAK)).expect("wait");
        let _t = engine.submit(wait(SerialEvents::BREAK)).expect("submit");
        core::assert_matches!(only(engine).outcome, TerminalOutcome::Failed { .. });
        let last = engine.submit(wait(SerialEvents::RING)).expect("wait");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        core::assert_matches!(done.done, Done::SerialWait(None));
        let _canceling = engine.cancel(last);
        core::assert_matches!(only(engine).outcome, TerminalOutcome::Canceled(_));
        // Teardown ends one nobody cancelled.
        let _t = engine.submit(wait(SerialEvents::BREAK)).expect("wait");
    });
}
