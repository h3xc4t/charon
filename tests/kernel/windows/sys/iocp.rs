#![expect(clippy::expect_used, clippy::excessive_nesting, reason = "native IOCP test fixture")]

use alloc::ffi::CString;
use arbitrary_int::u24;

use super::*;

use crate::backend::BackendMask;
use crate::buf::Heap;
use crate::engine::{Config, Engine};
use crate::op::{CancelEffect, Done, IpFamily, SyscallOp, TerminalOutcome};
use crate::path::AddrBuf;
use crate::process::ProcessControlBlock;

#[cfg(charon_hazmat)]
fn control_pipe() -> (Arc<OwnedDescriptor>, std::fs::File) {
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, PIPE_ACCESS_INBOUND};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS,
    };

    let path = format!(r"\\.\pipe\charon-control-{}", std::process::id());
    let wide: Vec<_> = path.encode_utf16().chain([0]).collect();
    // SAFETY: the path is terminated, and default security is requested.
    let raw = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            FILE_FLAG_OVERLAPPED | PIPE_ACCESS_INBOUND,
            PIPE_REJECT_REMOTE_CLIENTS,
            1,
            0,
            4096,
            0,
            ptr::null(),
        )
    };
    assert_ne!(raw, INVALID_HANDLE_VALUE);
    // SAFETY: CreateNamedPipeW returned an owned server handle.
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    let client = std::fs::OpenOptions::new().write(true).open(path).expect("connect pipe");
    let event = super::super::windows::new_event().expect("connect event");
    let mut entry = OVERLAPPED { hEvent: event.as_raw_handle(), ..OVERLAPPED::default() };
    // SAFETY: the client opened this server instance, so it is already
    // connected. The call reports ERROR_PIPE_CONNECTED without pending.
    let connected = unsafe { ConnectNamedPipe(raw, &raw mut entry) };
    assert_eq!(check(connected), Err(windows_sys::Win32::Foundation::ERROR_PIPE_CONNECTED));
    (Arc::new(OwnedDescriptor::Handle(handle)), client)
}

#[cfg(charon_hazmat)]
#[test]
fn buffered_control_pending_slot_survives_cancel_and_completion_races() {
    use std::io::Write as _;
    use std::os::windows::io::AsHandle as _;
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::Threading::{ResetEvent, WaitForSingleObject};

    let (handle, mut writer) = control_pipe();
    let port = notifier().expect("completion port");
    let pcb = ProcessControlBlock::new();
    let mut driver =
        Driver::new(port.as_handle(), 1, Quirks::empty(), pcb.console(), pcb.winsock())
            .expect("driver");
    assert!(driver.associate(&handle).expect("associate overlapped pipe"));
    let mut bytes = RawArray::<[u8; 2]>::new(1).expect("allocate");
    let out = bytes.get(0).expect("two output bytes");
    let raw = handle.as_handle().as_raw_handle();
    let mut events = VecDeque::new();
    let event = driver.control_event.as_ref().expect("control event").as_raw_handle();
    let mut observed = Ok(());

    for generation in 0..2 {
        // SAFETY: the driver keeps this event alive between operations.
        assert_ne!(unsafe { ResetEvent(event) }, 0);
        let cookie = CompletionCookie::for_slot(SyscallOpKind::RawIoctl, u24::new(0), generation);
        // The fixed compression query is usually immediate. An empty
        // connected pipe forces the same IOCP submit path to pend.
        let start = driver.issue_control(cookie, &handle, |entry| {
            // SAFETY: the fixture keeps its stable two-byte allocation
            // until completion and issue_control keeps the entry.
            observed = check(unsafe { ReadFile(raw, out.cast(), 2, ptr::null_mut(), entry) });
            observed
        });
        assert!(matches!(start, Start::Accepted));
        assert_eq!(observed, Err(ERROR_IO_PENDING));
        assert_eq!(Arc::strong_count(&handle), 2);
        driver.poll(&mut events, Wait::No).expect("pending poll");
        assert!(events.is_empty());

        if generation == 1 {
            writer.write_all(&[7, 9]).expect("release reader");
            // SAFETY: the driver's event is valid and only this fixture waits on it.
            assert_eq!(unsafe { WaitForSingleObject(event, 5_000) }, WAIT_OBJECT_0);
        }
        driver.cancel(cookie);
        driver.poll(&mut events, Wait::Yes).expect("terminal poll");
        let terminal = events.pop_front().expect("one terminal packet");
        assert_eq!(terminal.cookie, cookie);
        if generation == 0 {
            let error = terminal.result.expect_err("cancel before releasing the reader");
            assert_eq!(error.kind(), ErrorKind::Canceled);
            assert_eq!(
                error.os_code(),
                windows_sys::Win32::Foundation::ERROR_OPERATION_ABORTED.cast_signed()
            );
            assert!(matches!(terminal.moved, Moved::Nothing));
        } else {
            assert_eq!(terminal.result, Ok(2));
            // SAFETY: the successful packet confirms both bytes are initialized.
            assert_eq!(unsafe { out.read() }, [7, 9]);
        }
        assert_eq!(Arc::strong_count(&handle), 1);
        driver.poll(&mut events, Wait::No).expect("poll after completion");
        assert!(events.is_empty());
    }
    // SAFETY: both fixture requests have reached terminal completion.
    unsafe { bytes.free() };
}

fn lookup<'e>(host: &str) -> SyscallOp<'e, 'static, Heap> {
    SyscallOp::ResolveDns {
        host: CString::new(host).expect("host").into(),
        port: 443,
        family: Some(IpFamily::Ipv4),
        buf: AddrBuf::try_new().expect("allocate"),
    }
}

/// Store a real Winsock result and hold its callback until the test releases it.
fn pending_lookup(
    driver: &mut Driver<'_>,
    cookie: CompletionCookie,
    out: &AddrBuf,
    host: &str,
) -> *const OVERLAPPED {
    let host = CString::new(host).expect("numeric host");
    let host = lookup::wide_host(&host).expect("UTF-16 host");
    let mut lookup = Lookup::default();
    lookup.hints.ai_family = lookup::AF_INET;
    lookup.hints.ai_socktype = SOCK_STREAM;
    // SAFETY: a synchronous numeric lookup. The terminated host, hints and
    // output are valid through the call. Winsock owns the returned list.
    let result = unsafe {
        GetAddrInfoExW(
            host.as_ptr(),
            ptr::null(),
            NS_ALL,
            ptr::null(),
            &raw const lookup.hints,
            &raw mut lookup.result,
            ptr::null(),
            ptr::null_mut(),
            None,
            ptr::null_mut(),
        )
    };
    assert_eq!(result, 0);
    assert!(!lookup.result.is_null());
    assert!(
        driver
            .resolving
            .insert(cookie, Resolving { out: out.raw(), port: 443, discard: Cell::new(false) },)
            .is_ok()
    );
    lookup.port = Arc::into_raw(driver.routine_port().expect("lookup port"));
    let record = driver.lookups.get(usize_from(cookie.slot().value())).expect("lookup slot");
    // SAFETY: the slot has no lookup in flight, so no provider is accessing it.
    unsafe { record.write(lookup) };
    record.cast::<OVERLAPPED>()
}

#[test]
fn pending_lookup_cancellation_discards_only_its_own_result() {
    use std::os::windows::io::AsHandle as _;

    let pcb = ProcessControlBlock::new();
    pcb.winsock().start().expect("Winsock");
    let port = notifier().expect("completion port");
    let first = AddrBuf::try_new().expect("allocate");
    let second = AddrBuf::try_new().expect("allocate");
    let mut driver =
        Driver::new(port.as_handle(), 2, Quirks::empty(), pcb.console(), pcb.winsock())
            .expect("driver");
    let first_cookie = CompletionCookie::for_slot(SyscallOpKind::ResolveDns, u24::new(0), 0);
    let second_cookie = CompletionCookie::for_slot(SyscallOpKind::ResolveDns, u24::new(1), 0);
    let first_callback = pending_lookup(&mut driver, first_cookie, &first, "127.0.0.1");
    let second_callback = pending_lookup(&mut driver, second_cookie, &second, "127.0.0.2");

    driver.cancel(first_cookie);
    let mut events = VecDeque::new();
    driver.poll(&mut events, Wait::No).expect("poll before callback");
    assert!(events.is_empty());
    // SAFETY: both records are initialized and have yet to run their callback.
    unsafe { resolved(0, 0, first_callback) };
    // SAFETY: as above, for the other slot.
    unsafe { resolved(0, 0, second_callback) };
    driver.poll(&mut events, Wait::No).expect("poll after callbacks");
    let canceled = events.pop_front().expect("canceled completion");
    assert_eq!(canceled.cookie, first_cookie);
    assert_eq!(canceled.result.expect_err("canceled").kind(), ErrorKind::Canceled);
    assert_eq!(canceled.moved, Moved::Nothing);
    core::assert_matches!(first.addresses(), []);
    let completed = events.pop_front().expect("successful completion");
    assert_eq!(completed.cookie, second_cookie);
    core::assert_matches!(completed.result, Ok(count) if count > 0);
    assert_eq!(second.addresses().first(), Some(&SocketAddr::from(([127, 0, 0, 2], 443))));
    driver.poll(&mut events, Wait::No).expect("poll after reap");
    assert!(events.is_empty());
}

/// A callback already queued when cancellation arrives is still
/// discarded, and the slot's next lookup completes with its own result.
#[test]
fn queued_callback_is_discarded_and_its_slot_reused() {
    use std::os::windows::io::AsHandle as _;

    let pcb = ProcessControlBlock::new();
    pcb.winsock().start().expect("Winsock");
    let port = notifier().expect("completion port");
    let out = AddrBuf::try_new().expect("allocate");
    let mut driver =
        Driver::new(port.as_handle(), 1, Quirks::empty(), pcb.console(), pcb.winsock())
            .expect("driver");
    let cookie = CompletionCookie::for_slot(SyscallOpKind::ResolveDns, u24::new(0), 0);
    let callback = pending_lookup(&mut driver, cookie, &out, "127.0.0.1");
    // SAFETY: the record is initialized and has yet to run its callback.
    unsafe { resolved(0, 0, callback) };
    driver.cancel(cookie);
    let mut events = VecDeque::new();
    driver.poll(&mut events, Wait::No).expect("poll");
    let canceled = events.pop_front().expect("canceled completion");
    assert_eq!(canceled.cookie, cookie);
    assert_eq!(canceled.result.expect_err("canceled").kind(), ErrorKind::Canceled);
    assert_eq!(canceled.moved, Moved::Nothing);
    core::assert_matches!(out.addresses(), []);
    assert!(events.is_empty());

    let reused = CompletionCookie::for_slot(SyscallOpKind::ResolveDns, u24::new(0), 1);
    let callback = pending_lookup(&mut driver, reused, &out, "127.0.0.2");
    // SAFETY: as above, for the slot's next lookup.
    unsafe { resolved(0, 0, callback) };
    driver.poll(&mut events, Wait::No).expect("poll reused slot");
    let completed = events.pop_front().expect("successful completion");
    assert_eq!(completed.cookie, reused);
    core::assert_matches!(completed.result, Ok(count) if count > 0);
    assert_eq!(out.addresses().first(), Some(&SocketAddr::from(([127, 0, 0, 2], 443))));
    assert!(events.is_empty());
}

/// A provider abort the engine did not request is the lookup's own
/// timeout: it fails as `TimedOut` with Winsock's code and no addresses.
#[test]
fn provider_abort_fails_as_a_timeout() {
    use std::os::windows::io::AsHandle as _;
    use windows_sys::Win32::Networking::WinSock::WSA_E_CANCELLED;

    let pcb = ProcessControlBlock::new();
    pcb.winsock().start().expect("Winsock");
    let port = notifier().expect("completion port");
    let out = AddrBuf::try_new().expect("allocate");
    let mut driver =
        Driver::new(port.as_handle(), 1, Quirks::empty(), pcb.console(), pcb.winsock())
            .expect("driver");
    let cookie = CompletionCookie::for_slot(SyscallOpKind::ResolveDns, u24::new(0), 0);
    let callback = pending_lookup(&mut driver, cookie, &out, "127.0.0.1");
    // SAFETY: the record is initialized and has yet to run its callback.
    unsafe { resolved(WSA_E_CANCELLED.cast_unsigned(), 0, callback) };
    let mut events = VecDeque::new();
    driver.poll(&mut events, Wait::No).expect("poll");
    let failed = events.pop_front().expect("failed completion");
    assert_eq!(failed.cookie, cookie);
    let error = failed.result.expect_err("timed out");
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    assert_eq!(error.os_code(), WSA_E_CANCELLED);
    core::assert_matches!(out.addresses(), []);
    assert!(events.is_empty());
}

/// Teardown with a lookup pending keeps its record and the routine's
/// port, so a callback after the driver is gone still posts its packet.
#[test]
fn teardown_leaves_a_pending_lookup_its_record_and_port() {
    use std::os::windows::io::{AsHandle as _, AsRawHandle as _};

    let pcb = ProcessControlBlock::new();
    pcb.winsock().start().expect("Winsock");
    let port = notifier().expect("completion port");
    let out = AddrBuf::try_new().expect("allocate");
    let mut driver =
        Driver::new(port.as_handle(), 1, Quirks::empty(), pcb.console(), pcb.winsock())
            .expect("driver");
    let cookie = CompletionCookie::for_slot(SyscallOpKind::ResolveDns, u24::new(0), 0);
    let callback = pending_lookup(&mut driver, cookie, &out, "127.0.0.1");
    drop(driver);
    // SAFETY: the driver leaked the record because its lookup was in
    // flight; the callback has yet to run.
    unsafe { resolved(0, 0, callback) };
    let mut entries = [OVERLAPPED_ENTRY::default()];
    let mut removed = 0;
    // SAFETY: the port is open and the array holds one entry.
    let ok = unsafe {
        GetQueuedCompletionStatusEx(
            port.as_raw_handle(),
            entries.as_mut_ptr(),
            1,
            &raw mut removed,
            0,
            0,
        )
    };
    assert_ne!(ok, 0, "the routine posted its packet");
    assert_eq!(removed, 1);
    let [entry] = entries;
    assert_eq!(entry.lpCompletionKey, RESOLVE_KEY);
    assert_eq!(entry.lpOverlapped.cast_const(), callback);
}

#[test]
fn canceled_lookup_cannot_discard_another_slots_result() {
    let pcb = ProcessControlBlock::new();
    let config = Config::default().with_backends(BackendMask::WIN_IOCP).with_capacity(2);
    Engine::<Heap>::scope(&pcb, &config, |engine| {
        for _ in 0..16 {
            let first = engine.submit(lookup("localhost")).expect("first lookup");
            let second = engine.submit(lookup("127.0.0.2")).expect("second lookup");
            let first_cookie = first.cookie();
            let second_cookie = second.cookie();
            let _canceling = engine.cancel(first);
            let mut seen = [false; 2];
            for _ in 0..2 {
                let done = engine.wait().expect("wait").expect("lookup completion");
                let Done::ResolveDns { buf, .. } = done.done else {
                    core::assert_matches!(done.done, Done::ResolveDns { .. });
                    return;
                };
                if done.cookie == first_cookie {
                    let [first_seen, _] = &mut seen;
                    assert!(!*first_seen);
                    *first_seen = true;
                    assert!(match done.outcome {
                        TerminalOutcome::Canceled(CancelEffect::NoEffect) => buf.addresses().is_empty(),
                        TerminalOutcome::Completed(count) => count > 0,
                        TerminalOutcome::Canceled(_) | TerminalOutcome::Failed { .. } => false
                    }, "{:?}", done.outcome);
                } else {
                    let [_, second_seen] = &mut seen;
                    assert!(!*second_seen);
                    *second_seen = true;
                    assert_eq!(done.cookie, second_cookie);
                    core::assert_matches!(done.outcome, TerminalOutcome::Completed(count) if count > 0);
                    assert!(buf.addresses().iter().all(|addr| addr.ip() == core::net::Ipv4Addr::new(127, 0, 0, 2)));
                }
            }
            assert_eq!(seen, [true; 2]);
            assert!(engine.wait().expect("wait").is_none());
        }
        let _drained_on_drop = engine.submit(lookup("localhost")).expect("lookup for teardown");
    }).expect("IOCP engine");
}

#[test]
fn secondary_wake_keys_coalesce_and_never_emit_user_events() {
    use std::os::windows::io::AsHandle as _;

    let port = notifier().expect("completion port");
    let pcb = ProcessControlBlock::new();
    let mut driver =
        Driver::new(port.as_handle(), 4, Quirks::empty(), pcb.console(), pcb.winsock())
            .expect("driver");
    let mut events = VecDeque::new();

    // Control and unknown packets emit no user completions.
    for key in [WAKE_KEY, SIGNAL_KEY, 99] {
        driver.receive_packet(&PortPacket { key, address: 0, transferred: 0 }, &mut events);
    }
    assert!(events.is_empty());
    assert_eq!(driver.take_secondary_wakes(), BackendMask::empty());

    // Dedicated secondary keys accumulate and coalesce across duplicates.
    driver.receive_packet(&PortPacket { key: IORING_KEY, address: 0, transferred: 0 }, &mut events);
    driver.receive_packet(&PortPacket { key: IORING_KEY, address: 0, transferred: 0 }, &mut events);
    assert!(events.is_empty());
    assert_eq!(driver.take_secondary_wakes(), BackendMask::WIN_IORING);
    assert_eq!(driver.take_secondary_wakes(), BackendMask::empty());

    // Live port posts with `notify_with_key` coalesce in a single `poll`.
    notify_with_key(&port, IORING_KEY);
    notify_with_key(&port, RIO_KEY);
    notify_with_key(&port, WAKE_KEY);
    notify_with_key(&port, RIO_KEY);
    driver.poll(&mut events, Wait::No).expect("poll");
    assert!(events.is_empty());
    assert_eq!(driver.take_secondary_wakes(), BackendMask::WIN_IORING.union(BackendMask::WIN_RIO));
    assert_eq!(driver.take_secondary_wakes(), BackendMask::empty());
}
