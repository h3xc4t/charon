//! Native Windows checks for the first buffered device control.
#![cfg(all(windows, charon_hazmat, not(miri)))]
#![allow(unsafe_code, reason = "direct Win32 baseline and the T3 fixture")]
#![expect(clippy::expect_used, reason = "test failures identify the failed fixture step")]

use core::ptr;
use std::fs::{self, File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::{AsHandle as _, AsRawHandle as _};
use std::path::{Path, PathBuf};

use charon::backend::BackendMask;
use charon::buf::{Heap, IoBuf};
use charon::engine::{Config, Engine, Rejected};
use charon::error::ErrorKind;
use charon::hazmat;
use charon::op::{Done, SyscallOp, SyscallOpKind, TargetDescriptor, TerminalOutcome};
use charon::process::ProcessControlBlock;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_OVERLAPPED, SetFileCompletionNotificationModes,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::FSCTL_GET_COMPRESSION;
use windows_sys::Win32::System::WindowsProgramming::FILE_SKIP_COMPLETION_PORT_ON_SUCCESS;

struct Fixture(PathBuf);

impl Fixture {
    fn file(root: &Path, name: &str) -> Self {
        let path = root.join(format!("charon-control-{}-{name}", std::process::id()));
        File::create_new(&path).expect("create scratch file");
        Self(path)
    }

    fn open(&self, flags: u32) -> File {
        OpenOptions::new().read(true).custom_flags(flags).open(&self.0).expect("open scratch file")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_file(&self.0).expect("remove scratch file");
    }
}

fn ntfs() -> PathBuf {
    std::env::var_os("CHARON_TEST_NTFS_DIR").map_or_else(std::env::temp_dir, PathBuf::from)
}

fn baseline(file: &File) -> Result<[u8; 2], i32> {
    let mut format = [0_u8; 2];
    let mut returned = 0;
    // SAFETY: the synchronous handle, output and byte count are valid for the call.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_GET_COMPRESSION,
            ptr::null(),
            0,
            format.as_mut_ptr().cast(),
            2,
            &raw mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error().raw_os_error().expect("Win32 status"));
    }
    assert_eq!(returned, 2);
    Ok(format)
}

fn control<'e, 'fd>(
    target: TargetDescriptor<'e, 'fd>,
    code: u32,
    capacity: usize,
) -> SyscallOp<'e, 'fd, Heap> {
    let mut out = IoBuf::new(Heap::new(capacity));
    out.capacity_mut().fill(0xa5);
    out.set_len(capacity);
    // SAFETY: the fixtures use local filesystem handles with no outside users.
    unsafe { hazmat::device_io_control(target, code, out) }
}

fn reject(rejected: Rejected<'_, '_, Heap>, kind: ErrorKind, code: u32, before: &[u8]) {
    assert_eq!(rejected.error.kind(), kind);
    let SyscallOp::DeviceIoControl(call) = rejected.op else {
        assert!(false, "expected intact DeviceIoControl operation");
        return;
    };
    let (_, actual, buf) = call.into_parts();
    assert_eq!(actual, code);
    assert_eq!(buf.as_slice(), before);
}

#[test]
fn compression_matches_win32_and_reuses_a_slot() {
    let file = Fixture::file(&ntfs(), "compression");
    let expected = baseline(&file.open(0)).expect("scratch directory must be on NTFS");
    let pcb = ProcessControlBlock::new();
    let config = Config::default().with_capacity(1).with_backends(BackendMask::WIN_IOCP);
    Engine::scope(&pcb, &config, |engine| {
        assert_eq!(engine.active_backends(), BackendMask::WIN_IOCP);
        assert!(engine.supports(SyscallOpKind::RawIoctl));
        let id = engine.register(file.open(FILE_FLAG_OVERLAPPED)).expect("register").id();

        let mut prior = None;
        for _ in 0..2 {
            let ticket = engine
                .submit(control(id.into(), FSCTL_GET_COMPRESSION, 4))
                .expect("submit compression query");
            if let Some(previous) = prior {
                assert_ne!(ticket.cookie(), previous);
            }
            prior = Some(ticket.cookie());
            assert_eq!(
                engine.unregister(id).expect_err("in-flight handle").kind(),
                ErrorKind::Busy
            );
            let completion = engine.wait().expect("wait").expect("completion");
            assert_eq!(completion.cookie, ticket.cookie());
            assert_eq!(completion.outcome, TerminalOutcome::Completed(2));
            let Done::DeviceIoControl(out) = completion.done else {
                assert!(false, "expected output buffer");
                return;
            };
            assert_eq!(out.as_slice(), expected);
            assert!(engine.reap().is_none());
        }
        // The next query is still in flight at scope exit. Teardown drains it.
        let ticket = engine
            .submit(control(id.into(), FSCTL_GET_COMPRESSION, 2))
            .expect("query before teardown");
        assert_eq!(ticket.cookie().kind(), Some(SyscallOpKind::RawIoctl));
    })
    .expect("run IOCP engine");
}

#[test]
fn refuses_invalid_controls_and_handles_intact() {
    let file = Fixture::file(&ntfs(), "admission");
    let pcb = ProcessControlBlock::new();
    let config = Config::default().with_backends(BackendMask::WIN_IOCP);
    Engine::scope(&pcb, &config, |engine| {
        let id = engine.register(file.open(FILE_FLAG_OVERLAPPED)).expect("register").id();
        reject(
            engine.submit(control(id.into(), 0, 2)).expect_err("unknown code"),
            ErrorKind::Unsupported,
            0,
            &[0xa5; 2],
        );
        reject(
            engine.submit(control(id.into(), FSCTL_GET_COMPRESSION, 1)).expect_err("short output"),
            ErrorKind::InvalidInput,
            FSCTL_GET_COMPRESSION,
            &[0xa5],
        );
        let borrowed = file.open(FILE_FLAG_OVERLAPPED);
        reject(
            engine
                .submit(control(borrowed.as_handle().into(), FSCTL_GET_COMPRESSION, 2))
                .expect_err("borrowed handle"),
            ErrorKind::Unsupported,
            FSCTL_GET_COMPRESSION,
            &[0xa5; 2],
        );

        let sync = engine.register(file.open(0)).expect("register synchronous handle").id();
        reject(
            engine
                .submit(control(sync.into(), FSCTL_GET_COMPRESSION, 2))
                .expect_err("synchronous handle"),
            ErrorKind::Unsupported,
            FSCTL_GET_COMPRESSION,
            &[0xa5; 2],
        );
        let skip = file.open(FILE_FLAG_OVERLAPPED);
        let mode = u8::try_from(FILE_SKIP_COMPLETION_PORT_ON_SUCCESS).expect("Win32 flag");
        // SAFETY: valid overlapped file handle with no other users.
        assert_ne!(unsafe { SetFileCompletionNotificationModes(skip.as_raw_handle(), mode) }, 0);
        let skip = engine.register(skip).expect("register skip-success handle").id();
        reject(
            engine
                .submit(control(skip.into(), FSCTL_GET_COMPRESSION, 2))
                .expect_err("skip-success mode"),
            ErrorKind::Unsupported,
            FSCTL_GET_COMPRESSION,
            &[0xa5; 2],
        );

        drop(engine.unregister(id).expect("no operation used this handle"));
        reject(
            engine.submit(control(id.into(), FSCTL_GET_COMPRESSION, 2)).expect_err("stale handle"),
            ErrorKind::BadDescriptor,
            FSCTL_GET_COMPRESSION,
            &[0xa5; 2],
        );
        assert_eq!(engine.in_flight(), 0);
        assert!(engine.reap().is_none());
    })
    .expect("run IOCP engine");
}

#[test]
#[ignore = "set CHARON_TEST_NO_COMPRESSION_DIR to a scratch FAT volume"]
fn unsupported_filesystem_reports_the_win32_error() {
    let root = std::env::var_os("CHARON_TEST_NO_COMPRESSION_DIR").expect("scratch FAT directory");
    let file = Fixture::file(Path::new(&root), "unsupported");
    let expected = baseline(&file.open(0)).expect_err("filesystem cannot query compression");
    let pcb = ProcessControlBlock::new();
    let config = Config::default().with_backends(BackendMask::WIN_IOCP);
    Engine::scope(&pcb, &config, |engine| {
        let id = engine.register(file.open(FILE_FLAG_OVERLAPPED)).expect("register").id();
        let ticket = engine.submit(control(id.into(), FSCTL_GET_COMPRESSION, 2)).expect("submit");
        let completion = engine.wait().expect("wait").expect("completion");
        assert_eq!(completion.cookie, ticket.cookie());
        assert_eq!(completion.outcome.to_result().expect_err("kernel refusal").os_code(), expected);
        assert!(matches!(completion.done, Done::DeviceIoControl(out) if out.is_empty()));
        assert!(engine.reap().is_none());
    })
    .expect("run IOCP engine");
}
