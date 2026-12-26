#![expect(clippy::expect_used, reason = "failed fixture setup panics")]

use std::fs::OpenOptions;
use std::path::PathBuf;

use super::File;
use crate::buf::{Heap, IoBuf};
use crate::engine::Config;
use crate::process::ProcessControlBlock;
use crate::quirks::Quirks;
use crate::state::Unsubmitted;
use crate::task::EngineThread;
use crate::task::io::ByteSource as _;
use crate::task::test_support::local;

static PCB: ProcessControlBlock = ProcessControlBlock::new();

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let name = format!("charon-task-fs-{}-{name}", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::create_dir(&path).expect("directory");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

fn start() -> EngineThread {
    // FreeBSD creates no file without it.
    let config = Config::default().with_quirks(Quirks::OPEN_MAY_MODIFY_AT_FD_LIMIT);
    EngineThread::start(&PCB, &config).expect("engine")
}

fn filled(bytes: &[u8]) -> IoBuf<Heap, Unsubmitted> {
    let mut buf = IoBuf::try_heap(bytes.len()).expect("buffer");
    buf.put_slice(bytes);
    buf
}

fn options() -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED);
    }
    options.read(true).write(true).create(true).truncate(true);
    options
}

#[test]
fn a_file_is_written_and_read_by_position() {
    let engine = start();
    let handle = engine.handle();
    let scratch = Scratch::new("position");
    let path = scratch.0.join("file");
    local(async {
        let std = options().open(&path).expect("file");
        let file = File::from_std(&handle, std).await.expect("registered");
        file.write_all_at(filled(b"ferry across"), 0).await.expect("written");
        file.write_all_at(filled(b"FERRY"), 0).await.expect("written");
        file.sync_all().await.expect("stored");
        file.sync_data().await.expect("stored");
        let room = IoBuf::try_heap(4).expect("buffer");
        assert_eq!(file.read_at(room, 3).await.expect("read").1.as_slice(), b"RY a");
        file.set_len(8).await.expect("cut");

        let mut chunks = file.chunks(5);
        let mut found = Vec::new();
        while let Some(chunk) = chunks.next().await {
            found.push(chunk.expect("chunk").as_slice().to_vec());
        }
        assert_eq!(found, [b"FERRY".to_vec(), b" ac".to_vec()]);
    });
}

#[cfg(unix)]
#[test]
fn paths_are_made_and_removed() {
    use super::{create_dir, metadata, remove_dir, remove_file, rename};
    use crate::error::ErrorKind;
    use crate::op::FileKind;

    let engine = start();
    let handle = engine.handle();
    let scratch = Scratch::new("paths");
    let (inside, from, to) =
        (scratch.0.join("dir"), scratch.0.join("dir/from"), scratch.0.join("dir/to"));
    local(async {
        create_dir(&handle, &inside).await.expect("created");
        let file = File::create(&handle, &from).await.expect("created");
        file.write_all_at(filled(b"obol"), 0).await.expect("written");
        rename(&handle, &from, &to).await.expect("moved");
        let found = metadata(&handle, &to).await.expect("found");
        assert_eq!((found.kind, found.size), (Some(FileKind::File), Some(4)));
        let file = File::open(&handle, &to).await.expect("opened");
        let room = IoBuf::try_heap(9).expect("buffer");
        assert_eq!(file.read_at(room, 0).await.expect("read").1.as_slice(), b"obol");
        let missing = File::open(&handle, &from).await.expect_err("moved away");
        assert_eq!(missing.error.kind(), ErrorKind::NotFound);
        let directory = File::open(&handle, &inside).await.expect_err("no positions");
        assert_eq!(directory.error.kind(), ErrorKind::InvalidInput);
        remove_file(&handle, &to).await.expect("removed");
        remove_dir(&handle, &inside).await.expect("removed");
        assert!(!inside.exists());
    });
}

#[cfg(unix)]
#[test]
fn what_has_no_positions_comes_back() {
    use crate::error::ErrorKind;

    let engine = start();
    let (reader, _writer) = std::io::pipe().expect("pipe");
    let pipe = std::fs::File::from(std::os::fd::OwnedFd::from(reader));
    let (error, _pipe) = local(File::from_std(&engine.handle(), pipe)).expect_err("a pipe");
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
}
