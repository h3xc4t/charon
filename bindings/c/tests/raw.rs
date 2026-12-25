//! Commands that the caller names by their numbers.
#![expect(unsafe_code, reason = "the caller vouches for a command")]

use core::time::Duration;

use charon::engine::Config;
use charon::error::ErrorKind;
use charon::op::FcntlAccess;
use charon::quirks::Quirks;
use charon_c::host::{
    FileId, Finished, Host, HostError, Operation, RawArgument, RawOperation, copy,
};

#[cfg_attr(
    not(any(
        target_os = "linux",
        target_vendor = "apple",
        target_os = "freebsd",
        all(windows, charon_hazmat)
    )),
    expect(dead_code, reason = "nothing runs")
)]
const LIMIT: Option<Duration> = Some(Duration::from_secs(20));

fn host(quirks: Quirks) -> Host {
    Host::start(&Config::default().with_quirks(quirks)).unwrap()
}

fn memory(bytes: &[u8]) -> RawArgument {
    RawArgument::Memory(copy(bytes).unwrap(), FcntlAccess::ReadWrite)
}

#[cfg_attr(
    not(any(
        target_os = "linux",
        target_vendor = "apple",
        target_os = "freebsd",
        all(windows, charon_hazmat)
    )),
    expect(dead_code, reason = "nothing runs")
)]
fn run(host: &Host, operation: RawOperation) -> Finished {
    host.submit(Operation::Raw(operation), 1).unwrap();
    host.wait(LIMIT).unwrap()
}

fn refused(host: &Host, operation: RawOperation) -> ErrorKind {
    match host.submit(Operation::Raw(operation), 1) {
        Err(HostError::Engine(error)) => error.kind(),
        other => panic!("{other:?}"),
    }
}

fn file(host: &Host) -> FileId {
    host.open(&std::env::current_exe().unwrap(), std::fs::File::options().read(true)).unwrap()
}

/// A request to write memory needs a file, also when the memory was lent already.
#[test]
fn an_old_file_is_refused() {
    let host = host(Quirks::RAW_CONTROL_MAY_BLOCK);
    let old = file(&host);
    host.detach(old).unwrap();
    let _new = file(&host);
    // SAFETY: nothing runs.
    let operation = unsafe { RawOperation::any_fcntl(old, 0, memory(&[0; 64])) };
    assert_eq!(refused(&host, operation), ErrorKind::BadDescriptor);
    assert_eq!(refused(&host, RawOperation::fcntl(old, 0, None)), ErrorKind::BadDescriptor);
}

#[cfg(not(charon_hazmat))]
#[test]
fn a_usual_build_refuses_what_it_does_not_know() {
    let host = host(Quirks::RAW_CONTROL_MAY_BLOCK);
    let file = file(&host);
    let operations = [
        // SAFETY: nothing runs.
        unsafe { RawOperation::any_fcntl(file, 0x7fff_0000, RawArgument::None) },
        // SAFETY: as above.
        unsafe { RawOperation::ioctl(file, 0, RawArgument::Integer(1)) },
        // SAFETY: as above.
        unsafe { RawOperation::ioctl(file, 0, memory(&[0; 4])) },
        // SAFETY: as above.
        unsafe { RawOperation::uring(file, 0, charon_c::host::RawPayload::Short([0; 16]), None) },
    ];
    for operation in operations {
        assert_eq!(refused(&host, operation), ErrorKind::Unsupported);
    }
}

#[cfg(windows)]
#[test]
fn windows_has_no_fcntl() {
    let host = host(Quirks::RAW_CONTROL_MAY_BLOCK);
    let operation = RawOperation::fcntl(file(&host), 3, None);
    assert_eq!(refused(&host, operation), ErrorKind::Unsupported);
}

#[cfg(any(target_os = "linux", target_vendor = "apple", target_os = "freebsd"))]
mod unix {
    use charon::op::TerminalOutcome;
    use charon_c::host::{Output, Step};

    use super::*;

    const F_DUPFD: i32 = 0;
    const F_SETFD: i32 = 2;
    const F_GETFL: i32 = 3;
    const F_SETFL: i32 = 4;
    /// The command, the size of `struct flock`, and where its type is.
    const F_GETLK: (i32, usize, usize) = if cfg!(target_os = "linux") {
        (5, 32, 0)
    } else if cfg!(target_os = "freebsd") {
        (11, 32, 20)
    } else {
        (7, 24, 20)
    };
    const F_RDLCK: i16 = if cfg!(target_os = "linux") { 0 } else { 1 };
    const F_UNLCK: i16 = 2;

    fn numbered(operations: [Operation; 2]) -> Vec<Step> {
        operations.into_iter().zip(1..).collect()
    }

    fn returned(finished: &Finished) -> i32 {
        match finished.outcome {
            TerminalOutcome::Completed(value) => value.cast_signed(),
            TerminalOutcome::Failed { .. } | TerminalOutcome::Canceled { .. } => {
                panic!("{finished:?}")
            }
        }
    }

    #[test]
    fn known_commands_need_no_word() {
        let host = host(Quirks::default());
        let file = file(&host);
        let flags = returned(&run(&host, RawOperation::fcntl(file, F_GETFL, None)));
        assert_eq!(flags & 3, 0, "it is open to read");
        for (command, value) in [(F_SETFD, Some(0)), (F_DUPFD, Some(0)), (F_GETFL, Some(1))] {
            let operation = RawOperation::fcntl(file, command, value);
            assert_eq!(refused(&host, operation), ErrorKind::InvalidInput, "{command}");
        }
        let unknown = RawOperation::fcntl(file, 0x7fff_0000, None);
        assert_eq!(refused(&host, unknown), ErrorKind::Unsupported);
        // The flag that the engine relies on must stay.
        assert_eq!(
            refused(&host, RawOperation::fcntl(file, F_SETFL, Some(0))),
            ErrorKind::InvalidInput
        );
    }

    #[test]
    fn the_memory_comes_back() {
        let (host, (command, size, kind)) = (host(Quirks::default()), F_GETLK);
        let file = file(&host);
        let mut lock = [0; 32];
        lock[kind..kind + 2].copy_from_slice(&F_RDLCK.to_ne_bytes());
        let get = |bytes: &[u8]| {
            // SAFETY: the memory is a `struct flock`, or shorter, which is refused.
            unsafe { RawOperation::any_fcntl(file, command, memory(bytes)) }
        };
        assert_eq!(refused(&host, get(&lock[..size - 1])), ErrorKind::InvalidInput);
        let finished = run(&host, get(&lock[..size]));
        assert_eq!(returned(&finished), 0);
        let Output::Item(bytes) = &finished.output else { panic!("{finished:?}") };
        assert_eq!(bytes.as_slice().len(), size);
        assert_eq!(bytes.as_slice()[kind..kind + 2], F_UNLCK.to_ne_bytes());
    }

    #[test]
    fn a_chain_has_no_memory() {
        let host = host(Quirks::default());
        let file = file(&host);
        let flags = || Operation::Raw(RawOperation::fcntl(file, F_GETFL, None));
        host.submit_chain(numbered([flags(), flags()])).unwrap();
        for _ in 0..2 {
            returned(&host.wait(LIMIT).unwrap());
        }
        // SAFETY: nothing runs.
        let lock = unsafe { RawOperation::any_fcntl(file, F_GETLK.0, memory(&[0; 32])) };
        assert!(matches!(
            host.submit_chain(numbered([flags(), Operation::Raw(lock)])),
            Err(HostError::Engine(error)) if error.kind() == ErrorKind::Unsupported
        ));
    }

    #[cfg(charon_hazmat)]
    #[test]
    fn vouched_commands_run_with_the_quirk() {
        const FIONREAD: u64 = if cfg!(target_os = "linux") { 0x541b } else { 0x4004_667f };
        const UNKNOWN: i32 = 0x7fff_0000;

        let plain = host(Quirks::default());
        let file = file(&plain);
        // SAFETY: nothing runs.
        let operation = unsafe { RawOperation::ioctl(file, FIONREAD, memory(&[0; 4])) };
        assert_eq!(refused(&plain, operation), ErrorKind::Unsupported);

        let host = host(Quirks::RAW_CONTROL_MAY_BLOCK);
        let (reader, mut writer) = std::io::pipe().unwrap();
        std::io::Write::write_all(&mut writer, b"styx").unwrap();
        let end = host.attach(std::os::fd::OwnedFd::from(reader).into()).unwrap();
        // SAFETY: it writes an `int`.
        let finished = run(&host, unsafe { RawOperation::ioctl(end, FIONREAD, memory(&[0; 4])) });
        assert_eq!(returned(&finished), 0);
        let Output::Item(bytes) = &finished.output else { panic!("{finished:?}") };
        assert_eq!(bytes.as_slice(), 4_i32.to_ne_bytes());

        // SAFETY: the system knows no such command.
        let finished =
            run(&host, unsafe { RawOperation::any_fcntl(end, UNKNOWN, RawArgument::None) });
        assert!(matches!(finished.outcome, TerminalOutcome::Failed { .. }), "{finished:?}");
    }

    /// `SOCKET_URING_OP_SIOCINQ`, the size of the datagram that waits.
    #[cfg(all(charon_hazmat, target_os = "linux"))]
    #[test]
    fn a_driver_gets_a_command() {
        let host = host(Quirks::default());
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.send_to(b"styx", socket.local_addr().unwrap()).unwrap();
        let socket = host.attach(std::os::fd::OwnedFd::from(socket).into()).unwrap();
        let data = Some(copy(b"obol").unwrap());
        // SAFETY: the command uses no memory.
        let operation = unsafe {
            RawOperation::uring(socket, 0, charon_c::host::RawPayload::Short([0; 16]), data)
        };
        let finished = run(&host, operation);
        assert_eq!(returned(&finished), 4);
        let Output::Bytes(bytes) = &finished.output else { panic!("{finished:?}") };
        assert_eq!(bytes.as_slice(), b"obol");
    }
}

#[cfg(all(charon_hazmat, windows))]
#[test]
fn a_control_code_gives_its_bytes() {
    use charon_c::host::Output;

    const FSCTL_GET_COMPRESSION: u64 = 0x9003c;

    let host = host(Quirks::RAW_CONTROL_MAY_BLOCK);
    let file = file(&host);
    let control = |code, access| {
        let argument = RawArgument::Memory(copy(&[0xff; 2]).unwrap(), access);
        // SAFETY: the driver of the file system writes two bytes.
        unsafe { RawOperation::ioctl(file, code, argument) }
    };
    let finished = run(&host, control(FSCTL_GET_COMPRESSION, FcntlAccess::Write));
    let Output::Bytes(bytes) = &finished.output else { panic!("{finished:?}") };
    assert_eq!(bytes.as_slice().len(), 2);
    assert_ne!(bytes.as_slice(), [0xff; 2]);
    let read = control(FSCTL_GET_COMPRESSION, FcntlAccess::Read);
    assert_eq!(refused(&host, read), ErrorKind::Unsupported);
    assert_eq!(refused(&host, control(0, FcntlAccess::Write)), ErrorKind::Unsupported);
}
