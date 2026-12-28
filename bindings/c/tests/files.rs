//! Every file operation of a host.

extern crate alloc;

use alloc::ffi::CString;
use core::num::NonZeroU64;
use core::time::Duration;
use std::path::{Path, PathBuf};

use charon::buf::IoBuf;
use charon::engine::Config;
use charon::error::ErrorKind;
use charon::op::{
    Allocation, Disposition, FileAccess, FileAdvice, FileKind, LockMode, LockRange, LockWait,
    Metadata, Symlinks, SyncRangeFlags, SyscallOpKind, TerminalOutcome, UnlinkKind, XattrFlags,
};
use charon::options::{CacheMode, OpenSetup};
use charon::path::KernelPath;
use charon::quirks::Quirks;
use charon_c::host::{
    AttributeOwner, FileId, FileOperation, Finished, Host, HostError, Operation, Output, PathAt,
    copy, read_vectored, write_vectored,
};

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("charon-{name}-{}", std::process::id()));
        std::fs::create_dir(&path).expect("a new directory");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

fn config() -> Config {
    Config::default().with_quirks(Quirks::OPEN_MAY_MODIFY_AT_FD_LIMIT)
}

fn text(path: impl AsRef<Path>) -> KernelPath {
    let path = path.as_ref().to_str().expect("UTF-8").to_owned();
    CString::new(path).expect("no zero byte").into()
}

fn at(path: impl AsRef<Path>) -> PathAt {
    PathAt::new(None, text(path))
}

fn run(host: &Host, operation: FileOperation) -> Finished {
    let id = host.submit(Operation::File(operation), 5).expect("accepted");
    let finished = host.wait(Some(Duration::from_secs(20))).expect("a completion");
    assert_eq!((finished.id, finished.tag), (id, 5));
    finished
}

fn done(host: &Host, operation: FileOperation) -> Finished {
    let name = format!("{operation:?}");
    let finished = run(host, operation);
    assert!(matches!(finished.outcome, TerminalOutcome::Completed(_)), "{name}: {finished:?}");
    finished
}

fn failure(finished: &Finished) -> ErrorKind {
    let TerminalOutcome::Failed { error, .. } = finished.outcome else { panic!("{finished:?}") };
    error.kind()
}

fn refusal(host: &Host, operation: FileOperation) -> ErrorKind {
    match host.submit(Operation::File(operation), 0) {
        Err(HostError::Engine(error)) => error.kind(),
        other => panic!("{other:?}"),
    }
}

fn open(host: &Host, at: PathAt, access: FileAccess, disposition: Disposition) -> FileId {
    let open = FileOperation::Open { at, access, disposition, setup: OpenSetup::new() };
    let Output::File(file) = done(host, open).output else { panic!("no file") };
    file
}

fn metadata(host: &Host, at: PathAt, symlinks: Symlinks) -> Metadata {
    let Output::Metadata(metadata) = done(host, FileOperation::Metadata { at, symlinks }).output
    else {
        panic!("no metadata")
    };
    metadata
}

#[test]
fn a_file_is_opened_changed_described_and_closed() {
    let scratch = Scratch::new("files");
    let path = scratch.0.join("one");
    let host = Host::start(&config()).expect("an engine");
    let file = open(&host, at(&path), FileAccess::ReadWrite, Disposition::CreateNew);
    let mut data = IoBuf::try_heap(5).expect("memory");
    data.fill_from(b"hello");
    host.submit(Operation::Write { file, offset: Some(0), data }, 0).expect("accepted");
    let written = host.wait(None).expect("a completion");
    assert_eq!(written.outcome, TerminalOutcome::Completed(5));

    done(&host, FileOperation::Sync { file, data_only: true });
    done(&host, FileOperation::Sync { file, data_only: false });
    done(&host, FileOperation::Truncate { file, len: 4 });
    let found = metadata(&host, at(&path), Symlinks::Follow);
    assert_eq!((found.size, found.kind), (Some(4), Some(FileKind::File)));

    // What a system lacks is refused, and never half done.
    let len = NonZeroU64::new(8192).expect("not 0");
    let range = FileOperation::SyncRange { file, offset: 0, len: 0, flags: SyncRangeFlags::WRITE };
    let advise = FileOperation::Advise { file, offset: 0, len: 0, advice: FileAdvice::Random };
    let allocate =
        FileOperation::Allocate { file, offset: 0, len, mode: Allocation::ReserveKeepSize };
    for (kind, operation) in [
        (SyscallOpKind::SyncFileRange, range),
        (SyscallOpKind::FileAdvise, advise),
        (SyscallOpKind::Fallocate, allocate),
    ] {
        // A supported kind can still lack one mode, which the engine or the system refuses.
        let error = match host.submit(Operation::File(operation), 0) {
            Err(HostError::Engine(error)) => error,
            Err(HostError::Closed) => panic!("{kind:?}: closed"),
            Ok(_) => match host.wait(None).expect("a completion").outcome {
                TerminalOutcome::Completed(_) => continue,
                TerminalOutcome::Failed { error, .. } => error,
                other @ TerminalOutcome::Canceled(_) => panic!("{kind:?}: {other:?}"),
            },
        };
        assert_eq!(error.kind(), ErrorKind::Unsupported, "{kind:?}");
    }
    assert_eq!(metadata(&host, at(&path), Symlinks::Follow).size, Some(4));

    done(&host, FileOperation::Close(file));
    assert_eq!(refusal(&host, FileOperation::Close(file)), ErrorKind::BadDescriptor);
    assert_eq!(refusal(&host, FileOperation::Truncate { file, len: 0 }), ErrorKind::BadDescriptor);
}

#[test]
fn paths_start_at_an_open_directory() {
    let scratch = Scratch::new("paths");
    let host = Host::start(&config()).expect("an engine");
    let make = FileOperation::CreateDirectory(at(scratch.0.join("d")));
    done(&host, make);
    let mut reading = std::fs::OpenOptions::new();
    reading.read(true);
    let directory = host.open(&scratch.0, &mut reading).expect("a directory");
    let here = |name: &str| PathAt::new(Some(directory), text(name));

    let file = open(&host, here("a"), FileAccess::Write, Disposition::OpenOrCreate);
    let again = FileOperation::Open {
        at: here("a"),
        access: FileAccess::Write,
        disposition: Disposition::CreateNew,
        setup: OpenSetup::new(),
    };
    assert_eq!(failure(&run(&host, again)), ErrorKind::AlreadyExists);
    let wrong = PathAt::new(Some(file), text("b"));
    assert_eq!(refusal(&host, FileOperation::CreateDirectory(wrong)), ErrorKind::NotADirectory);
    done(&host, FileOperation::Close(file));

    done(&host, FileOperation::Rename { from: here("a"), to: here("b") });
    let link = FileOperation::Link { from: here("b"), to: here("c"), symlinks: Symlinks::Follow };
    done(&host, link);
    assert_eq!(metadata(&host, here("b"), Symlinks::Follow).links, Some(2));
    if cfg!(unix) {
        done(&host, FileOperation::Symlink { target: text("b"), link: here("s") });
        let itself = metadata(&host, here("s"), Symlinks::DoNotFollow);
        assert_eq!(itself.kind, Some(FileKind::Symlink));
        let target = metadata(&host, here("s"), Symlinks::Follow);
        assert_eq!(target.kind, Some(FileKind::File));
        done(&host, FileOperation::Remove { at: here("s"), kind: UnlinkKind::File });
    }
    for name in ["b", "c"] {
        done(&host, FileOperation::Remove { at: here(name), kind: UnlinkKind::File });
    }
    done(&host, FileOperation::Remove { at: here("d"), kind: UnlinkKind::Directory });
    let gone = FileOperation::Metadata { at: here("b"), symlinks: Symlinks::Follow };
    assert_eq!(failure(&run(&host, gone)), ErrorKind::NotFound);
    assert_eq!(std::fs::read_dir(&scratch.0).expect("the directory").count(), 0);
}

#[test]
fn locks_hold_until_they_are_released() {
    let scratch = Scratch::new("locks");
    let host = Host::start(&config()).expect("an engine");
    let path = scratch.0.join("locked");
    let one = open(&host, at(&path), FileAccess::ReadWrite, Disposition::CreateNew);
    let two = open(&host, at(&path), FileAccess::ReadWrite, Disposition::OpenExisting);
    let range = LockRange::WholeFile;
    let lock = |file, mode| FileOperation::Lock { file, mode, range, wait: LockWait::Fail };
    done(&host, lock(one, LockMode::Exclusive));
    assert_eq!(failure(&run(&host, lock(two, LockMode::Shared))), ErrorKind::WouldBlock);
    done(&host, FileOperation::Unlock { file: one, range });
    done(&host, lock(two, LockMode::Shared));
    done(&host, lock(one, LockMode::Shared));
}

#[test]
fn attributes_belong_to_a_path_or_an_open_file() {
    let scratch = Scratch::new("attributes");
    let host = Host::start(&config()).expect("an engine");
    let path = scratch.0.join("one");
    let file = open(&host, at(&path), FileAccess::ReadWrite, Disposition::CreateNew);
    let owners = || [AttributeOwner::Path(text(&path)), AttributeOwner::File(file)];
    let name = || text("user.charon");
    for (owner, reader) in owners().into_iter().zip(owners().into_iter().rev()) {
        let mut value = IoBuf::try_heap(3).expect("memory");
        value.fill_from(b"abc");
        let flags = XattrFlags::ReplaceOrCreate;
        let set = FileOperation::SetAttribute { owner, name: name(), value, flags };
        if !host.supports(SyscallOpKind::SetXattr) {
            assert_eq!(refusal(&host, set), ErrorKind::Unsupported);
            continue;
        }
        let set = run(&host, set);
        if matches!(set.outcome, TerminalOutcome::Failed { error, .. }
            if error.kind() == ErrorKind::Unsupported)
        {
            // Some file systems have no attributes.
            continue;
        }
        assert!(matches!(set.outcome, TerminalOutcome::Completed(_)), "{set:?}");
        let get = FileOperation::GetAttribute { owner: reader, name: name(), len: 16 };
        assert_eq!(done(&host, get).output.bytes(), Some(&b"abc"[..]));
    }
}

/// A full host refuses to open, so that it creates no file it cannot keep.
#[test]
fn an_open_without_a_place_creates_nothing() {
    let scratch = Scratch::new("full");
    let host = Host::start(&config().with_capacity(1)).expect("an engine");
    let create = |name: &str| FileOperation::Open {
        at: at(scratch.0.join(name)),
        access: FileAccess::Write,
        disposition: Disposition::CreateNew,
        setup: OpenSetup::new(),
    };
    // A failure gives the place back.
    for _ in 0..3 {
        let missing = FileOperation::Open {
            at: at(scratch.0.join("missing")),
            access: FileAccess::Read,
            disposition: Disposition::OpenExisting,
            setup: OpenSetup::new(),
        };
        assert_eq!(failure(&run(&host, missing)), ErrorKind::NotFound);
    }
    let Output::File(first) = done(&host, create("first")).output else { panic!("no file") };
    assert_eq!(refusal(&host, create("second")), ErrorKind::Busy);
    assert!(!scratch.0.join("second").exists());
    done(&host, FileOperation::Close(first));
    done(&host, create("second"));
}

fn move_bytes(host: &Host, operation: Operation) -> Finished {
    let id = host.submit(operation, 5).expect("accepted");
    let finished = host.wait(Some(Duration::from_secs(20))).expect("a completion");
    assert_eq!((finished.id, finished.tag), (id, 5));
    finished
}

fn transferred(finished: &Finished) -> u32 {
    let TerminalOutcome::Completed(count) = finished.outcome else { panic!("{finished:?}") };
    count
}

fn refused(result: Result<impl core::fmt::Debug, HostError>) -> ErrorKind {
    match result {
        Err(HostError::Engine(error)) => error.kind(),
        other => panic!("{other:?}"),
    }
}

fn opened(host: &Host, path: &Path, cache: CacheMode) -> FileId {
    let finished = done(
        host,
        FileOperation::Open {
            at: at(path),
            access: FileAccess::ReadWrite,
            disposition: Disposition::OpenOrCreate,
            setup: OpenSetup { cache, ..OpenSetup::default() },
        },
    );
    let Output::File(file) = finished.output else { panic!("{finished:?}") };
    file
}

#[test]
fn parts_are_written_and_read_in_order() {
    let scratch = Scratch::new("parts");
    let host = Host::start(&config()).expect("a host");
    let file = opened(&host, &scratch.0.join("file"), CacheMode::Cached);
    assert_eq!(host.alignment(file), Ok([0; 3]));

    let parts: [&[u8]; 3] = [b"one", b"twofold", b"3"];
    let write = write_vectored(file, Some(0), parts.into_iter()).expect("memory");
    assert_eq!(transferred(&move_bytes(&host, write)), 11);
    // The file ends within the second part, so the third one stays empty.
    let read = read_vectored(file, Some(1), &[4, 100, 5]).expect("memory");
    let finished = move_bytes(&host, read);
    assert_eq!(transferred(&finished), 10);
    let read: Vec<_> = finished.output.parts().iter().map(IoBuf::as_slice).collect();
    assert_eq!(read, [b"netw".as_slice(), b"ofold3", b""]);

    let invalid = ErrorKind::InvalidInput;
    assert_eq!(read_vectored(file, None, &[1; 17]).expect_err("too many").kind(), invalid);
    let none = read_vectored(file, Some(0), &[]).expect("memory");
    assert_eq!(refused(host.submit(none, 0)), invalid);
    let empty = read_vectored(file, Some(0), &[1, 0]).expect("memory");
    assert_eq!(refused(host.submit(empty, 0)), invalid);
    let unknown = read_vectored(FileId(77), Some(0), &[1]).expect("memory");
    assert_eq!(refused(host.submit(unknown, 0)), ErrorKind::BadDescriptor);
    assert_eq!(refused(host.alignment(FileId(77))), ErrorKind::BadDescriptor);
}

#[test]
fn direct_files_need_only_aligned_offsets_and_lengths() {
    // Not the system's directory for temporary files, which may be in memory.
    let path =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("direct-{}", std::process::id()));
    let host = Host::start(&config()).expect("a host");
    if cfg!(any(target_os = "openbsd", target_os = "illumos", target_os = "redox")) {
        let (access, disposition) = (FileAccess::ReadWrite, Disposition::OpenOrCreate);
        let setup = OpenSetup { cache: CacheMode::Direct, ..OpenSetup::default() };
        let open = FileOperation::Open { at: at(&path), access, disposition, setup };
        assert_eq!(failure(&run(&host, open)), ErrorKind::Unsupported);
        return;
    }
    let file = opened(&host, &path, CacheMode::Direct);
    let [offset, len, most] = host.alignment(file).expect("a file");
    assert!(offset > 0 && len > 0, "{offset} {len}");
    // Pages are the most that any file system here asks for.
    let size = usize::try_from(offset.max(len).max(4096)).expect("small");
    let at = u64::try_from(size).expect("small");
    let block = |byte: u8| [byte].repeat(size);
    let (a, b, c) = (block(b'a'), block(b'b'), block(b'c'));

    let write = Operation::Write { file, offset: Some(0), data: copy(&a).expect("memory") };
    assert_eq!(usize::try_from(transferred(&move_bytes(&host, write))), Ok(size));
    let parts = [b.as_slice(), &c].into_iter();
    let write = write_vectored(file, Some(at), parts).expect("memory");
    assert_eq!(usize::try_from(transferred(&move_bytes(&host, write))), Ok(size * 2));

    let read = Operation::Read { file, offset: Some(at), len: size };
    assert_eq!(move_bytes(&host, read).output.bytes(), Some(b.as_slice()));
    let read = read_vectored(file, Some(0), &[size, size, size]).expect("memory");
    let finished = move_bytes(&host, read);
    let read: Vec<_> = finished.output.parts().iter().map(IoBuf::as_slice).collect();
    assert_eq!(read, [a.as_slice(), &b, &c]);

    if cfg!(windows) {
        // What the host reports as the limit is accepted, in parts of whole pages.
        let half = b"d".repeat(usize::try_from(most / 2).expect("small"));
        let parts = [half.as_slice(), &half].into_iter();
        let write = write_vectored(file, Some(0), parts).expect("memory");
        assert_eq!(u64::from(transferred(&move_bytes(&host, write))), most);
    }

    let invalid = ErrorKind::InvalidInput;
    let position = Operation::Read { file, offset: None, len: size };
    assert_eq!(refused(host.submit(position, 0)), invalid);
    if len > 1 {
        let short = Operation::Read { file, offset: Some(0), len: size - 1 };
        assert_eq!(refused(host.submit(short, 0)), invalid);
        let short = Operation::Write { file, offset: Some(0), data: copy(b"x").expect("memory") };
        assert_eq!(refused(host.submit(short, 0)), invalid);
    }
    drop(host);
    std::fs::remove_file(path).expect("removed");
}

#[test]
fn a_range_is_copied_inside_the_system() {
    let scratch = Scratch::new("copy");
    std::fs::write(scratch.0.join("from"), "0123456789").expect("written");
    let host = Host::start(&config()).expect("a host");
    let from = opened(&host, &scratch.0.join("from"), CacheMode::Cached);
    let to = opened(&host, &scratch.0.join("to"), CacheMode::Cached);
    let copy = Operation::CopyRange { from, from_offset: Some(2), to, to_offset: Some(0), len: 5 };
    if host.supports(SyscallOpKind::CopyFileRange) {
        assert_eq!(transferred(&move_bytes(&host, copy)), 5);
        assert_eq!(std::fs::read(scratch.0.join("to")).expect("a file"), b"23456");
    } else {
        assert_eq!(refused(host.submit(copy, 0)), ErrorKind::Unsupported);
    }
}
