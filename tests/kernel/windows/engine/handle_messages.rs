#![expect(clippy::unreachable, reason = "unexpected fixture completion fails the test")]

use std::os::windows::fs::FileExt as _;
use std::os::windows::io::{
    AsHandle as _, AsRawHandle as _, AsRawSocket as _, FromRawSocket as _, OwnedSocket,
};
use std::path::Path;
use std::process::Command;

use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
use windows_sys::Win32::Networking::WinSock::{
    AF_UNIX, FD_SET, INVALID_SOCKET, SOCK_STREAM, SOCKADDR_UN, TIMEVAL, WSA_FLAG_NO_HANDLE_INHERIT,
    WSA_FLAG_OVERLAPPED, WSASocketW, accept, bind, connect, listen, select,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, OpenProcess, PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION, SetEvent,
    WaitForSingleObject,
};

use super::*;
use crate::net::{HandleBuf, HandleReceipt, WinHandleReceive};
use crate::op::HandleList;

fn unix_address(path: &Path) -> SOCKADDR_UN {
    let mut address = SOCKADDR_UN { sun_family: AF_UNIX, ..SOCKADDR_UN::default() };
    let path = path.to_str().expect("test socket path is UTF-8").as_bytes();
    assert!(path.len() < address.sun_path.len());
    for (byte, target) in path.iter().zip(&mut address.sun_path) {
        *target = byte.cast_signed();
    }
    address
}

fn unix_socket() -> OwnedSocket {
    PCB.winsock().start().expect("Winsock");
    // SAFETY: a new overlapped socket with no caller buffers.
    let raw = unsafe {
        WSASocketW(
            i32::from(AF_UNIX),
            SOCK_STREAM,
            0,
            core::ptr::null(),
            0,
            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
        )
    };
    assert_ne!(raw, INVALID_SOCKET);
    // SAFETY: Winsock returned a new owned socket.
    unsafe { OwnedSocket::from_raw_socket(raw.try_into().expect("valid socket")) }
}

fn raw_socket(socket: &OwnedSocket) -> usize {
    usize::try_from(socket.as_raw_socket()).expect("valid socket")
}

fn bind_listener(address: &SOCKADDR_UN) -> OwnedSocket {
    let listener = unix_socket();
    let len = i32::try_from(size_of::<SOCKADDR_UN>()).expect("socket address size");
    // SAFETY: the socket and address are valid for the call.
    assert_eq!(unsafe { bind(raw_socket(&listener), core::ptr::from_ref(address).cast(), len) }, 0);
    // SAFETY: the listener is a live bound stream socket.
    assert_eq!(unsafe { listen(raw_socket(&listener), 1) }, 0);
    listener
}

fn accept_client(listener: &OwnedSocket) -> OwnedSocket {
    let mut read = FD_SET { fd_count: 1, ..FD_SET::default() };
    read.fd_array[0] = raw_socket(listener);
    let deadline = TIMEVAL { tv_sec: 8, tv_usec: 0 };
    // SAFETY: the one-element set and bounded deadline are valid for the call.
    let ready = unsafe {
        select(0, &raw mut read, core::ptr::null_mut(), core::ptr::null_mut(), &raw const deadline)
    };
    assert_eq!(ready, 1, "fixture client reached listener");
    // SAFETY: the listener stays open and the peer address is not requested.
    let raw = unsafe { accept(raw_socket(listener), core::ptr::null_mut(), core::ptr::null_mut()) };
    assert_ne!(raw, INVALID_SOCKET);
    // SAFETY: Winsock returned a new owned socket.
    unsafe { OwnedSocket::from_raw_socket(raw.try_into().expect("valid socket")) }
}

fn connect_client(address: &SOCKADDR_UN) -> OwnedSocket {
    let socket = unix_socket();
    let len = i32::try_from(size_of::<SOCKADDR_UN>()).expect("socket address size");
    // SAFETY: the socket and address are valid for the call.
    let connected =
        unsafe { connect(raw_socket(&socket), core::ptr::from_ref(address).cast(), len) };
    assert_eq!(connected, 0);
    socket
}

struct SocketPath(PathBuf);

impl Drop for SocketPath {
    fn drop(&mut self) {
        std::fs::remove_file(&self.0).ok();
    }
}

fn event() -> OwnedHandle {
    // SAFETY: an unnamed, non-inheritable event without a security override.
    let raw = unsafe { CreateEventW(core::ptr::null(), 1, 0, core::ptr::null()) };
    assert!(!raw.is_null());
    // SAFETY: the kernel returned an owned event.
    unsafe { OwnedHandle::from_raw_handle(raw) }
}

struct FileRange(File);

// SAFETY: the fixture writes all bytes in the fixed range before sharing it.
unsafe impl OpaqueSource for FileRange {
    fn capacity(&self) -> usize {
        4
    }

    fn initially_initialized(&self) -> usize {
        4
    }
}

// SAFETY: the owned file keeps the fixed range live across moves and threads.
unsafe impl crate::buf::HandleSource for FileRange {
    fn descriptor(&self) -> BorrowedDescriptor<'_> {
        self.0.as_handle()
    }

    fn offset(&self) -> u64 {
        2
    }
}

fn receive_events(peer: OwnedSocket) {
    Engine::<Heap>::scope(&PCB, &config(IOCP), |engine| {
        assert_eq!(engine.active_backends(), IOCP);
        let target = engine.register(peer).expect("register transport");
        // SAFETY: this isolated connection is framed by the parent fixture.
        // It transfers only newly duplicated ordinary event handles.
        let receive = unsafe {
            WinHandleReceive::new(target.into(), HandleBuf::try_new().expect("allocate"))
        };
        let _ticket = engine.submit(SyscallOp::RecvHandles { receive }).expect("receive");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(1));
        let Done::RecvHandles(mut buf) = done.done else { unreachable!("handle buffer") };
        let Some(HandleReceipt::Message { marker: b'm', handles }) = buf.take() else {
            unreachable!("parent's framed descriptor message");
        };
        assert_eq!(handles.len(), 2);
        for handle in handles {
            let OwnedDescriptor::Handle(handle) = handle else { unreachable!("ordinary handle") };
            // SAFETY: the parent transferred an event whose ownership is now here.
            assert_ne!(unsafe { SetEvent(handle.as_raw_handle()) }, 0);
        }

        // SAFETY: the same trusted parent now sends one fresh file handle.
        let receive = unsafe { WinHandleReceive::new(target.into(), buf) };
        let _ticket = engine.submit(SyscallOp::RecvHandles { receive }).expect("receive range");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(1));
        let Done::RecvHandles(mut buf) = done.done else { unreachable!("handle buffer") };
        let Some(HandleReceipt::Message { marker: b'r', handles }) = buf.take() else {
            unreachable!("parent's file range");
        };
        let [OwnedDescriptor::Handle(file)] = handles.into_array().expect("one file") else {
            unreachable!("file handle");
        };
        let mut bytes = [0; 4];
        assert_eq!(File::from(file).seek_read(&mut bytes, 2).expect("read range"), 4);
        assert_eq!(&bytes, b"cdef");
    })
    .expect("child engine");
}

#[test]
fn iocp_handle_messages_transfer_to_a_separate_process() {
    const CHILD: &str = "CHARON_TEST_WIN_HANDLE_CHILD";
    const NAME: &str = "engine::windows_tests::handle_messages::iocp_handle_messages_transfer_to_a_separate_process";
    if let Some(path) = std::env::var_os(CHILD) {
        receive_events(connect_client(&unix_address(Path::new(&path))));
        return;
    }

    let path = SocketPath(ntfs().join(format!("charon-handle-{}.sock", std::process::id())));
    let listener = bind_listener(&unix_address(&path.0));
    let mut child = Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", NAME])
        .env(CHILD, &path.0)
        .spawn()
        .expect("start receiver");
    let peer = accept_client(&listener);
    let originals: HandleList = (0..2).map(|_| OwnedDescriptor::Handle(event())).collect();
    // SAFETY: the caller's process ID is live. An owned real handle returns.
    let wrong = unsafe {
        OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION, 0, std::process::id())
    };
    assert!(!wrong.is_null());
    // SAFETY: OpenProcess returned an owned process handle.
    let wrong = unsafe { OwnedHandle::from_raw_handle(wrong) };
    Engine::<Heap>::scope(&PCB, &config(IOCP), |engine| {
        assert_eq!(engine.active_backends(), IOCP);
        let target = engine.register(peer).expect("register transport");
        let rejected = engine
            .submit(SyscallOp::SendHandles {
                target: target.into(),
                marker: b'm',
                // A refused move keeps the originals, as a refused copy does.
                transfer: crate::op::HandleTransfer::MoveOnSuccess,
                handles: crate::op::boxed_handles(originals).expect("allocate"),
                process: wrong.as_handle(),
            })
            .expect_err("wrong peer");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        let SyscallOp::SendHandles { handles, .. } = rejected.op else {
            unreachable!("original descriptor list");
        };
        let _ticket = engine
            .submit(SyscallOp::SendHandles {
                target: target.into(),
                marker: b'm',
                transfer: crate::op::HandleTransfer::Copy,
                handles,
                process: child.as_handle(),
            })
            .expect("send");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(1));
        let Done::SendHandles(handles) = done.done else { unreachable!("original events") };
        for handle in *handles {
            let OwnedDescriptor::Handle(handle) = handle else { unreachable!("ordinary event") };
            // SAFETY: the fixture owns this event until the bounded wait ends.
            let wait = unsafe { WaitForSingleObject(handle.as_raw_handle(), 8_000) };
            assert_eq!(wait, WAIT_OBJECT_0);
        }

        let source = FileRange(scratch_file_with_flags("handle-range", 0));
        assert_eq!(source.0.seek_write(b"abcdef", 0).expect("populate range"), 6);
        let (op, range) = SyscallOp::<Heap>::send_handle_range_to_process(
            target.into(),
            child.as_handle(),
            b'r',
            &source,
        )
        .expect("build range transfer");
        assert_eq!(range, (2, 4));
        // Move the duplicate the range transfer prepared: a completed send
        // closes it here and returns an empty list.
        let SyscallOp::SendHandles { target, marker, handles, process, .. } = op else {
            unreachable!("handle message");
        };
        let op = SyscallOp::SendHandles {
            target,
            marker,
            transfer: crate::op::HandleTransfer::MoveOnSuccess,
            handles,
            process,
        };
        let _ticket = engine.submit(op).expect("send range");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(1));
        core::assert_matches!(done.done, Done::SendHandles(handles) if handles.is_empty());
    })
    .expect("parent engine");
    assert!(child.wait().expect("child exit").success());
}

#[test]
fn iocp_handle_receive_cancels_and_rejects_a_partial_frame() {
    use windows_sys::Win32::Networking::WinSock::send;

    let path =
        SocketPath(ntfs().join(format!("charon-handles-partial-{}.sock", std::process::id())));
    let address = unix_address(&path.0);
    let listener = bind_listener(&address);
    let client = connect_client(&address);
    let peer = accept_client(&listener);

    Engine::<Heap>::scope(&PCB, &config(IOCP), |engine| {
        let target = engine.register(peer).expect("register transport");
        // SAFETY: the private peer sends no handle values on this connection.
        let receive = unsafe {
            WinHandleReceive::new(target.into(), HandleBuf::try_new().expect("allocate"))
        };
        let ticket = engine.submit(SyscallOp::RecvHandles { receive }).expect("receive");
        assert!(engine.reap().is_none());
        let _ticket = engine.cancel(ticket);
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Canceled(CancelEffect::NoEffect));
        let Done::RecvHandles(mut buf) = done.done else { unreachable!("receive buffer") };
        assert!(buf.take().is_none());

        // SAFETY: same private connection. Its only bytes form an incomplete header.
        let receive = unsafe { WinHandleReceive::new(target.into(), buf) };
        let _ticket = engine.submit(SyscallOp::RecvHandles { receive }).expect("retry");
        let prefix = b"m";
        // SAFETY: the fixture owns the connected socket and this live source byte.
        let bytes = unsafe { send(raw_socket(&client), prefix.as_ptr(), 1, 0) };
        assert_eq!(bytes, 1);
        drop(client);

        let done = only(engine);
        core::assert_matches!(
            done.outcome,
            TerminalOutcome::Failed { effect: FailureEffect::Uncertain, .. }
        );
        let Done::RecvHandles(mut buf) = done.done else { unreachable!("receive buffer") };
        assert!(buf.take().is_none());
        assert!(engine.reap().is_none());
    })
    .expect("engine");
}

fn receive_socket(peer: OwnedSocket, destination: &str) {
    use std::os::windows::io::AsSocket as _;
    use windows_sys::Win32::Foundation::{GetHandleInformation, HANDLE_FLAG_INHERIT};

    let (peer, buf) = Engine::<Heap>::scope(&PCB, &config(IOCP), |engine| {
        let target = engine.register(peer).expect("register transport");
        // SAFETY: the private, framed connection is to the trusted parent.
        let receive = unsafe {
            WinHandleReceive::with_sockets(target.into(), HandleBuf::try_new().expect("allocate"))
        };
        let refused =
            engine.submit(SyscallOp::RecvHandles { receive }).expect_err("Q14 defaults off");
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
        let SyscallOp::RecvHandles { receive } = refused.op else { unreachable!("receive vouch") };
        let peer = engine.unregister(target).expect("untouched transport");
        (peer, receive.buf)
    })
    .expect("default engine");

    let config = config(IOCP).with_quirks(Quirks::WINDOWS_SOCKET_TRANSFER_MAY_LEAK);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let target = engine.register(peer).expect("register transport");
        // SAFETY: the parent sends fresh ordinary handles and unmodified
        // provider records for this process on this framed connection.
        let receive = unsafe { WinHandleReceive::with_sockets(target.into(), buf) };
        let _ticket = engine.submit(SyscallOp::RecvHandles { receive }).expect("receive");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(1));
        let Done::RecvHandles(mut buf) = done.done else { unreachable!("receive buffer") };
        let Some(HandleReceipt::Message { marker: b's', handles }) = buf.take() else {
            unreachable!("parent's framed socket");
        };
        let [OwnedDescriptor::Socket(socket), OwnedDescriptor::Handle(event)] =
            handles.into_array().expect("one socket and one event")
        else {
            unreachable!("mixed frame preserves source order");
        };
        let mut flags = 0;
        let raw = crate::sys::windows::socket_as_handle(socket.as_socket()).as_raw_handle();
        // SAFETY: the received socket and the output word are live.
        let observed = unsafe { GetHandleInformation(raw, &raw mut flags) };
        assert_ne!(observed, 0);
        assert_eq!(flags & HANDLE_FLAG_INHERIT, 0);
        let socket = std::net::UdpSocket::from(socket);
        assert_eq!(socket.send_to(b"provider", destination).expect("socket works"), 8);
        // SAFETY: the parent sent this owned event.
        let signaled = unsafe { SetEvent(event.as_raw_handle()) };
        assert_ne!(signaled, 0);
    })
    .expect("opted-in engine");
}

#[test]
fn iocp_socket_transfer_requires_q14_and_preserves_mixed_order() {
    const CHILD: &str = "CHARON_TEST_WIN_SOCKET_CHILD";
    const DESTINATION: &str = "CHARON_TEST_WIN_SOCKET_DESTINATION";
    const NAME: &str = "engine::windows_tests::handle_messages::iocp_socket_transfer_requires_q14_and_preserves_mixed_order";
    if let Some(path) = std::env::var_os(CHILD) {
        let destination = std::env::var(DESTINATION).expect("parent UDP destination");
        receive_socket(connect_client(&unix_address(Path::new(&path))), &destination);
        return;
    }

    let destination = std::net::UdpSocket::bind("127.0.0.1:0").expect("UDP destination");
    destination.set_read_timeout(Some(Duration::from_secs(8))).expect("receive timeout");
    let address = destination.local_addr().expect("UDP address");
    let outgoing = std::net::UdpSocket::bind("127.0.0.1:0").expect("source socket");
    let source_address = outgoing.local_addr().expect("source address");
    let originals = [OwnedDescriptor::from(outgoing), OwnedDescriptor::Handle(event())]
        .into_iter()
        .collect::<HandleList>();
    let path = SocketPath(ntfs().join(format!("charon-socket-{}.sock", std::process::id())));
    let listener = bind_listener(&unix_address(&path.0));
    let mut child = Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", NAME])
        .env(CHILD, &path.0)
        .env(DESTINATION, address.to_string())
        .spawn()
        .expect("start receiver");
    let peer = accept_client(&listener);

    let (peer, handles) = Engine::<Heap>::scope(&PCB, &config(IOCP), |engine| {
        let target = engine.register(peer).expect("register transport");
        let refused = engine
            .submit(SyscallOp::SendHandles {
                target: target.into(),
                marker: b's',
                transfer: crate::op::HandleTransfer::Copy,
                handles: crate::op::boxed_handles(originals).expect("allocate"),
                process: child.as_handle(),
            })
            .expect_err("Q14 defaults off");
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
        let SyscallOp::SendHandles { handles, .. } = refused.op else {
            unreachable!("source list")
        };
        (engine.unregister(target).expect("untouched transport"), handles)
    })
    .expect("default engine");

    let config = config(IOCP).with_quirks(Quirks::WINDOWS_SOCKET_TRANSFER_MAY_LEAK);
    Engine::<Heap>::scope(&PCB, &config, |engine| {
        let target = engine.register(peer).expect("register transport");
        let _ticket = engine
            .submit(SyscallOp::SendHandles {
                target: target.into(),
                marker: b's',
                transfer: crate::op::HandleTransfer::Copy,
                handles,
                process: child.as_handle(),
            })
            .expect("send");
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(1));
        let Done::SendHandles(handles) = done.done else { unreachable!("originals") };
        let [OwnedDescriptor::Socket(_), OwnedDescriptor::Handle(event)] =
            handles.into_array().expect("original order")
        else {
            unreachable!("source order");
        };
        // SAFETY: the fixture owns its event for this bounded wait.
        let observed = unsafe { WaitForSingleObject(event.as_raw_handle(), 8_000) };
        assert_eq!(observed, WAIT_OBJECT_0);
        let mut bytes = [0; 16];
        let (count, from) = destination.recv_from(&mut bytes).expect("transferred socket sent");
        assert_eq!(bytes.get(..count), Some(b"provider".as_slice()));
        assert_eq!(from, source_address);
    })
    .expect("opted-in engine");
    assert!(child.wait().expect("child exit").success());
}

/// This process, as a handle-message peer: both ends of a connection made
/// here belong to it.
fn own_process() -> OwnedHandle {
    // SAFETY: this process's ID is live. An owned real handle returns.
    let raw = unsafe {
        OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION, 0, std::process::id())
    };
    assert!(!raw.is_null());
    // SAFETY: OpenProcess returned an owned process handle.
    unsafe { OwnedHandle::from_raw_handle(raw) }
}

/// Behind `Quirks::POOL_MAY_WAIT` the pool's workers send and receive
/// handle frames on an `AF_UNIX` stream: a receive waits for its frame,
/// a frame with sockets needs `Quirks::WINDOWS_SOCKET_TRANSFER_MAY_LEAK`
/// as well, and end of stream before a frame reports no marker. Without
/// the waiting flag the pool refuses with the operation intact.
#[test]
fn waiting_pool_passes_handle_frames_when_enabled() {
    let path = SocketPath(ntfs().join(format!("charon-pool-handles-{}.sock", std::process::id())));
    let address = unix_address(&path.0);
    let listener = bind_listener(&address);
    let client = connect_client(&address);
    let peer = accept_client(&listener);
    let process = own_process();
    let pool = POOL.union(BackendMask::INLINE);

    let peer = Engine::<Heap>::scope(&PCB, &config(pool), |engine| {
        let target = engine.register(peer).expect("register transport");
        // SAFETY: this private connection carries frames from this test only.
        let receive = unsafe {
            WinHandleReceive::new(target.into(), HandleBuf::try_new().expect("allocate"))
        };
        let refused = engine.submit(SyscallOp::RecvHandles { receive }).expect_err("waits");
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(refused.op, SyscallOp::RecvHandles { .. });
        engine.unregister(target).expect("untouched transport")
    })
    .expect("default engine");

    let waiting = config(pool).with_quirks(Quirks::POOL_MAY_WAIT);
    Engine::<Heap>::scope(&PCB, &waiting, |engine| {
        let sender = engine.register(client).expect("register sender");
        let inbound = engine.register(peer).expect("register receiver");
        // SAFETY: this private connection carries fresh event handles that
        // this test duplicates for itself.
        let receive = unsafe {
            WinHandleReceive::new(inbound.into(), HandleBuf::try_new().expect("allocate"))
        };
        let ticket = engine.submit(SyscallOp::RecvHandles { receive }).expect("receive");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
        assert!(engine.reap().is_none(), "nothing sent yet");
        let originals: HandleList = (0..2).map(|_| OwnedDescriptor::Handle(event())).collect();
        let ticket = engine
            .submit(SyscallOp::SendHandles {
                target: sender.into(),
                marker: b'm',
                transfer: crate::op::HandleTransfer::Copy,
                handles: crate::op::boxed_handles(originals).expect("allocate"),
                process: process.as_handle(),
            })
            .expect("send");
        assert_eq!(engine.backend_of(ticket.cookie()), Some(Backend::BlockingPool));
        let [first, second] = both(engine);
        let (sent, got) =
            if matches!(first.done, Done::SendHandles(_)) { (first, second) } else { (second, first) };
        assert_eq!(sent.outcome, TerminalOutcome::Completed(1));
        assert_eq!(got.outcome, TerminalOutcome::Completed(1));
        let Done::RecvHandles(mut buf) = got.done else { unreachable!("handle buffer") };
        let Some(HandleReceipt::Message { marker: b'm', handles }) = buf.take() else {
            unreachable!("framed events");
        };
        assert_eq!(handles.len(), 2);
        for handle in handles {
            let OwnedDescriptor::Handle(handle) = handle else { unreachable!("ordinary handle") };
            // SAFETY: the duplicate received is owned here.
            assert_ne!(unsafe { SetEvent(handle.as_raw_handle()) }, 0);
        }
        let Done::SendHandles(originals) = sent.done else { unreachable!("original events") };
        for handle in *originals {
            let OwnedDescriptor::Handle(handle) = handle else { unreachable!("ordinary event") };
            // SAFETY: the fixture owns this event for the bounded wait.
            assert_eq!(unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) }, WAIT_OBJECT_0);
        }

        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("socket to pass");
        let refused = engine
            .submit(SyscallOp::SendHandles {
                target: sender.into(),
                marker: b's',
                transfer: crate::op::HandleTransfer::Copy,
                handles: crate::op::boxed_handles(
                    [OwnedDescriptor::from(socket)].into_iter().collect(),
                )
                .expect("allocate"),
                process: process.as_handle(),
            })
            .expect_err("Q14 defaults off");
        assert_eq!(refused.error.kind(), ErrorKind::Unsupported);
        core::assert_matches!(refused.op, SyscallOp::SendHandles { ref handles, .. } if handles.len() == 1);

        // SAFETY: same private connection; the test closes its sending end.
        let receive = unsafe { WinHandleReceive::new(inbound.into(), buf) };
        let _ticket = engine.submit(SyscallOp::RecvHandles { receive }).expect("receive");
        drop(engine.unregister(sender).expect("sender"));
        let done = only(engine);
        assert_eq!(done.outcome, TerminalOutcome::Completed(0));
        let Done::RecvHandles(mut buf) = done.done else { unreachable!("handle buffer") };
        core::assert_matches!(buf.take(), Some(HandleReceipt::NoMarker));
    })
    .expect("waiting engine");
}

/// Closes each round's client at about the time its receive starts.
fn close_in_step(round: &AtomicU32, clients: std::sync::mpsc::Receiver<OwnedSocket>) {
    for (this, client) in (1..).zip(clients) {
        while round.load(Ordering::Acquire) < this {
            core::hint::spin_loop();
        }
        for _ in 0..this % 1024 {
            core::hint::spin_loop();
        }
        drop(client);
    }
}

/// A plain receive in odd rounds, a handle message's in even ones.
fn racing_receive(this: u32, peer: Resource<'_>) -> SyscallOp<'_, 'static, Heap> {
    if this % 2 == 1 {
        return SyscallOp::Recv { target: peer.into(), buf: IoBuf::try_heap(8).expect("heap") };
    }
    let buf = HandleBuf::try_new().expect("allocate");
    // SAFETY: the private peer sends no handle values on this connection.
    SyscallOp::RecvHandles { receive: unsafe { WinHandleReceive::new(peer.into(), buf) } }
}

/// IOCP cancels a receive that Windows lost the close for and receives
/// again, handle messages included. A caller's own cancel still ends it. The
/// timeout only turns a lost close into a failure.
#[test]
fn an_overlapped_receive_sees_a_racing_close() {
    const ROUNDS: u32 = 40_000;
    let path = SocketPath(ntfs().join(format!("charon-iocp-close-{}.sock", std::process::id())));
    let address = unix_address(&path.0);
    let listener = bind_listener(&address);
    let round = AtomicU32::new(0);
    let (clients, closing) = std::sync::mpsc::sync_channel::<OwnedSocket>(1);
    thread::scope(|scope| {
        let round = &round;
        thread::Builder::new()
            .spawn_scoped(scope, move || close_in_step(round, closing))
            .expect("closing thread");
        // Owned here, so a failure ends the closing thread too.
        let clients = clients;
        Engine::<Heap>::scope(&PCB, &config(IOCP), |engine| {
            for this in 1..=ROUNDS {
                let client = connect_client(&address);
                let peer = engine.register(accept_client(&listener)).expect("register");
                let limit = SyscallOp::Timeout { duration: Duration::from_secs(5) };
                let limit = engine.submit(limit).expect("timeout");
                clients.send(client).expect("closing thread");
                round.store(this, Ordering::Release);
                let ticket = engine.submit(racing_receive(this, peer)).expect("receive");
                let cancel = this % 8 == 1;
                let _canceling = cancel.then(|| engine.cancel(ticket));
                let done = only(engine);
                assert!(!matches!(done.done, Done::Timeout), "round {this}: the close was lost");
                let canceled =
                    cancel && done.outcome == TerminalOutcome::Canceled(CancelEffect::NoEffect);
                assert!(canceled || done.outcome == TerminalOutcome::Completed(0), "{done:?}");
                let _canceling = engine.cancel(limit);
                assert!(matches!(only(engine).done, Done::Timeout));
                drop(engine.unregister(peer).expect("idle"));
            }
        })
        .expect("engine");
    });
}

/// Windows can lose a close that races the start of a receive, about once in
/// thousands, so the receive waits in `WSAPoll` first.
#[test]
fn a_waiting_pool_receive_sees_a_racing_close() {
    let path = SocketPath(ntfs().join(format!("charon-pool-close-{}.sock", std::process::id())));
    let address = unix_address(&path.0);
    let listener = bind_listener(&address);
    let waiting = config(POOL).with_quirks(Quirks::POOL_MAY_WAIT);
    Engine::<Heap>::scope(&PCB, &waiting, |engine| {
        for round in 0..6000_u32 {
            let client = connect_client(&address);
            let peer = engine.register(accept_client(&listener)).expect("register");
            let op =
                SyscallOp::Recv { target: peer.into(), buf: IoBuf::try_heap(8).expect("heap") };
            let _ticket = engine.submit(op).expect("receive");
            for _ in 0..(round % 256) * 40 {
                core::hint::spin_loop();
            }
            drop(client);
            assert_eq!(only(engine).outcome, TerminalOutcome::Completed(0));
            drop(engine.unregister(peer).expect("idle"));
        }
    })
    .expect("engine");
}

/// With `Quirks::WINDOWS_SOCKET_TRANSFER_MAY_LEAK` as well, the waiting
/// pool passes a socket, in order beside an ordinary handle; the socket
/// received is not inheritable and works.
#[test]
fn waiting_pool_passes_sockets_with_q14() {
    use std::os::windows::io::AsSocket as _;
    use windows_sys::Win32::Foundation::{GetHandleInformation, HANDLE_FLAG_INHERIT};

    let path = SocketPath(ntfs().join(format!("charon-pool-sockets-{}.sock", std::process::id())));
    let address = unix_address(&path.0);
    let listener = bind_listener(&address);
    let client = connect_client(&address);
    let peer = accept_client(&listener);
    let process = own_process();
    let pool = POOL.union(BackendMask::INLINE);
    let destination = std::net::UdpSocket::bind("127.0.0.1:0").expect("destination");
    destination.set_read_timeout(Some(Duration::from_secs(8))).expect("timeout");
    let both_flags =
        config(pool).with_quirks(Quirks::POOL_MAY_WAIT | Quirks::WINDOWS_SOCKET_TRANSFER_MAY_LEAK);
    Engine::<Heap>::scope(&PCB, &both_flags, |engine| {
        let sender = engine.register(client).expect("register sender");
        let inbound = engine.register(peer).expect("register receiver");
        // SAFETY: this private connection carries a fresh ordinary handle
        // and a provider record made for this process.
        let receive = unsafe {
            WinHandleReceive::with_sockets(inbound.into(), HandleBuf::try_new().expect("allocate"))
        };
        let _ticket = engine.submit(SyscallOp::RecvHandles { receive }).expect("receive");
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("socket to pass");
        let _ticket = engine
            .submit(SyscallOp::SendHandles {
                target: sender.into(),
                marker: b's',
                transfer: crate::op::HandleTransfer::Copy,
                handles: crate::op::boxed_handles(
                    [OwnedDescriptor::from(socket), OwnedDescriptor::Handle(event())]
                        .into_iter()
                        .collect(),
                )
                .expect("allocate"),
                process: process.as_handle(),
            })
            .expect("send");
        let [first, second] = both(engine);
        assert_eq!(first.outcome, TerminalOutcome::Completed(1));
        assert_eq!(second.outcome, TerminalOutcome::Completed(1));
        let got = if matches!(first.done, Done::RecvHandles(_)) { first } else { second };
        let Done::RecvHandles(mut buf) = got.done else { unreachable!("handle buffer") };
        let Some(HandleReceipt::Message { marker: b's', handles }) = buf.take() else {
            unreachable!("framed socket");
        };
        let [OwnedDescriptor::Socket(socket), OwnedDescriptor::Handle(_event)] =
            handles.into_array().expect("one socket and one event")
        else {
            unreachable!("source order");
        };
        let mut flags = 0;
        let raw = crate::sys::windows::socket_as_handle(socket.as_socket()).as_raw_handle();
        // SAFETY: the received socket and the output word are live.
        assert_ne!(unsafe { GetHandleInformation(raw, &raw mut flags) }, 0);
        assert_eq!(flags & HANDLE_FLAG_INHERIT, 0);
        let socket = std::net::UdpSocket::from(socket);
        let to = destination.local_addr().expect("address");
        assert_eq!(socket.send_to(b"provider", to).expect("socket works"), 8);
        let mut bytes = [0; 16];
        let count = destination.recv(&mut bytes).expect("passed socket sent");
        assert_eq!(bytes.get(..count), Some(b"provider".as_slice()));
    })
    .expect("opted-in engine");
}

#[cfg(feature = "quic")]
#[test]
fn quic_over_windows_unix_stream() {
    let path = SocketPath(ntfs().join(format!("charon-quic-{}.sock", std::process::id())));
    let address = unix_address(&path.0);
    let listener = bind_listener(&address);
    let client = std::net::TcpStream::from(connect_client(&address));
    let server = std::net::TcpStream::from(accept_client(&listener));
    quic::byte_exchange(&client, &server, &server, &client);
}
