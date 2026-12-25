//! The native module of the Ruby binding. `lib/charon.rb` puts the public interface over it.
//!
//! No method here waits for the system, because it would hold the lock of the Ruby VM. Completions
//! go into a queue, and a byte in a pipe tells a Ruby thread to take them. Ruby knows how to wait
//! for a pipe without its lock.

#![expect(missing_docs, reason = "`magnus::init` makes a public function without any")]

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::time::Duration;
use std::fs::OpenOptions;
use std::io::{PipeReader, PipeWriter, Write as _};
use std::os::fd::IntoRawFd;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread::{Builder, JoinHandle};

use charon::buf::IoBuf;
use charon::engine::Config;
use charon::error::{Error, ErrorKind};
use charon::op::{CancelEffect, FailureEffect, SyscallOpKind, TerminalOutcome};
use charon_c::host::{FileId, Finished, Host, HostError, Operation, OperationId};
use magnus::{Class as _, Module as _, Object as _, RArray, RString, Ruby, function, method};

/// The name of a kind of error, and the system's code.
struct Failure(String, i32);

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self(format!("{:?}", error.kind()), error.os_code())
    }
}

impl From<HostError> for Failure {
    fn from(error: HostError) -> Self {
        match error {
            HostError::Engine(error) => error.into(),
            HostError::Closed => Self(String::from("Closed"), 0),
        }
    }
}

/// The number of a file or an operation, and the kind of error and its code if there is none.
type Answer = (Option<u64>, Option<String>, i32);

fn answer(result: Result<u64, impl Into<Failure>>) -> Answer {
    match result.map_err(Into::into) {
        Ok(number) => (Some(number), None, 0),
        Err(Failure(kind, os_code)) => (None, Some(kind), os_code),
    }
}

/// What the Ruby thread takes.
enum Done {
    Operation(Finished),
    /// A file was opened or closed for this tag.
    File(u64, Result<u64, HostError>),
}

#[derive(Default)]
struct Queue(Mutex<VecDeque<Done>>);

impl Queue {
    fn lock(&self) -> MutexGuard<'_, VecDeque<Done>> {
        // Nothing panics while it holds the lock.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn push(&self, done: Done, mut wake: &PipeWriter) {
        let mut queue = self.lock();
        let sleeps = queue.is_empty();
        queue.push_back(done);
        drop(queue);
        if sleeps {
            // It fails if Ruby has closed its end, and then nobody waits.
            wake.write_all(&[0]).ok();
        }
    }
}

/// Files are opened and closed on a thread of their own.
enum FileWork {
    Open(PathBuf, OpenOptions, u64),
    Close(FileId, u64),
}

fn work_on_files(host: &Host, work: &Receiver<FileWork>, queue: &Queue, wake: &PipeWriter) {
    while let Ok(next) = work.recv() {
        let done = match next {
            FileWork::Open(path, mut options, tag) => {
                Done::File(tag, host.open(&path, &mut options).map(|file| file.0))
            }
            FileWork::Close(file, tag) => Done::File(tag, host.detach(file).map(|()| 0)),
        };
        queue.push(done, wake);
    }
}

fn deliver(host: &Host, queue: &Queue, wake: &PipeWriter) {
    while let Ok(finished) = host.wait(None) {
        queue.push(Done::Operation(finished), wake);
    }
}

struct Running {
    host: Arc<Host>,
    queue: Arc<Queue>,
    /// Gone after `shutdown`, which ends the thread that opens files.
    files: Mutex<Option<Sender<FileWork>>>,
    /// Ruby takes it once.
    wakes: Mutex<Option<PipeReader>>,
    threads: Vec<JoinHandle<()>>,
}

/// An engine on a thread of its own.
#[magnus::wrap(class = "Charon::Native", free_immediately)]
struct Native(Running);

impl Drop for Running {
    fn drop(&mut self) {
        self.shutdown();
        for thread in self.threads.drain(..) {
            // It does not panic, and there would be nobody to tell.
            thread.join().ok();
        }
    }
}

impl Running {
    fn start(capacity: u32, workers: usize) -> Result<Self, Failure> {
        let config = Config::default().with_capacity(capacity).with_workers(workers);
        let host = Arc::new(Host::start(&config)?);
        let queue = Arc::new(Queue::default());
        let io = |error: std::io::Error| Failure::from(Error::from(error));
        let (wakes, wake) = std::io::pipe().map_err(io)?;
        let wake_for_files = wake.try_clone().map_err(io)?;
        let (files, work) = channel();
        // From here on a drop ends the threads that have started.
        let mut running = Self {
            host: Arc::clone(&host),
            queue: Arc::clone(&queue),
            files: Mutex::new(Some(files)),
            wakes: Mutex::new(Some(wakes)),
            threads: Vec::new(),
        };
        running.threads.try_reserve_exact(2).map_err(|_| Error::new(ErrorKind::OutOfMemory))?;
        let (files_host, files_queue) = (Arc::clone(&host), Arc::clone(&queue));
        running.spawn("charon-files", move || {
            work_on_files(&files_host, &work, &files_queue, &wake_for_files);
        })?;
        running.spawn("charon-ruby", move || deliver(&host, &queue, &wake))?;
        Ok(running)
    }

    #[expect(clippy::disallowed_methods, reason = "`drop` joins it")]
    fn spawn(&mut self, name: &str, body: impl FnOnce() + Send + 'static) -> Result<(), Failure> {
        let thread = Builder::new().name(String::from(name)).spawn(body).map_err(Error::from)?;
        self.threads.push(thread);
        Ok(())
    }

    fn shutdown(&self) {
        self.host.shutdown();
        drop(self.files.lock().unwrap_or_else(PoisonError::into_inner).take());
    }

    fn file_work(&self, work: FileWork) -> Answer {
        let files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
        let sent = files.as_ref().is_some_and(|files| files.send(work).is_ok());
        answer(if sent { Ok(0) } else { Err(HostError::Closed) })
    }
}

impl Native {
    fn start(capacity: u32, workers: usize) -> (Option<Self>, Option<String>, i32) {
        match Running::start(capacity, workers) {
            Ok(running) => (Some(Self(running)), None, 0),
            Err(Failure(kind, os_code)) => (None, Some(kind), os_code),
        }
    }

    /// The descriptor of the pipe that wakes the Ruby thread, which owns it from now on. The pipe
    /// ends once nothing more comes.
    fn take_pipe(&self) -> Option<i32> {
        let pipe = self.0.wakes.lock().unwrap_or_else(PoisonError::into_inner).take();
        pipe.map(IntoRawFd::into_raw_fd)
    }

    /// Nil for a name that charon does not have.
    #[expect(clippy::needless_pass_by_value, reason = "magnus converts arguments by value")]
    fn supports(&self, name: String) -> Option<bool> {
        let kind = SyscallOpKind::ALL.into_iter().find(|kind| format!("{kind:?}") == name)?;
        Some(self.0.host.supports(kind))
    }

    fn open(&self, path: PathBuf, flags: u32, tag: u64) -> Answer {
        let has = |flag: u32| flags & flag != 0;
        let mut options = OpenOptions::new();
        options.read(has(1)).write(has(2)).create(has(4)).truncate(has(8)).create_new(has(16));
        self.0.file_work(FileWork::Open(path, options, tag))
    }

    fn close_file(&self, file: u64, tag: u64) -> Answer {
        self.0.file_work(FileWork::Close(FileId(file), tag))
    }

    fn submit(&self, operation: Operation, tag: u64) -> Answer {
        answer(self.0.host.submit(operation, tag).map(|id| id.0))
    }

    fn read(&self, file: u64, offset: Option<u64>, len: usize, tag: u64) -> Answer {
        self.submit(Operation::Read { file: FileId(file), offset, len }, tag)
    }

    fn write(&self, file: u64, offset: Option<u64>, data: RString, tag: u64) -> Answer {
        let bytes = data.to_bytes();
        let mut copy = match IoBuf::try_heap_zeroed(bytes.len()) {
            Ok(copy) => copy,
            Err(error) => return answer(Err(error)),
        };
        copy.set_len(bytes.len());
        copy.as_mut_slice().copy_from_slice(&bytes);
        self.submit(Operation::Write { file: FileId(file), offset, data: copy }, tag)
    }

    fn sleep(&self, seconds: f64, tag: u64) -> Answer {
        // One that is too long for a `Duration` is as good as endless.
        let time = Duration::try_from_secs_f64(seconds).unwrap_or(Duration::MAX);
        self.submit(Operation::Sleep(time), tag)
    }

    /// It may have ended already.
    fn cancel(&self, operation: u64) {
        self.0.host.cancel(OperationId(operation)).ok();
    }

    fn shutdown(&self) {
        self.0.shutdown();
    }

    /// The next completion, or nil: tag, number of the file, kind of error, system's code, effect,
    /// transferred, lost and data.
    fn take(ruby: &Ruby, native: &Self) -> Result<Option<RArray>, magnus::Error> {
        let Some(done) = ({ native.0.queue.lock().pop_front() }) else { return Ok(None) };
        let array = ruby.ary_new_capa(8);
        let finished = match done {
            Done::Operation(finished) => finished,
            Done::File(tag, result) => {
                let (file, kind, os_code) = answer(result);
                array.push(tag)?;
                array.push(file)?;
                array.push(kind)?;
                array.push(os_code)?;
                array.push("none")?;
                array.push(0)?;
                array.push(0)?;
                array.push(ruby.qnil())?;
                return Ok(Some(array));
            }
        };
        let (failure, (effect, transferred, lost)) = match finished.outcome {
            TerminalOutcome::Completed(moved) => (None, ("none", moved, 0)),
            TerminalOutcome::Canceled(effect) => {
                let effect = match effect {
                    CancelEffect::NoEffect => ("none", 0, 0),
                    CancelEffect::Partial(moved) => ("partial", moved.get(), 0),
                    CancelEffect::PartialLoss { transferred, lost } => {
                        ("partial_loss", transferred, lost.get())
                    }
                    CancelEffect::Committed => ("committed", 0, 0),
                    CancelEffect::Uncertain => ("uncertain", 0, 0),
                };
                (Some(Error::new(ErrorKind::Canceled).into()), effect)
            }
            TerminalOutcome::Failed { error, effect } => {
                let effect = match effect {
                    FailureEffect::NoEffect => ("none", 0, 0),
                    FailureEffect::Partial(moved) => ("partial", moved.get(), 0),
                    FailureEffect::PartialLoss { transferred, lost } => {
                        ("partial_loss", transferred, lost.get())
                    }
                    FailureEffect::Uncertain => ("uncertain", 0, 0),
                };
                (Some(error.into()), effect)
            }
        };
        let Failure(kind, os_code) = failure.unwrap_or(Failure(String::new(), 0));
        array.push(finished.tag)?;
        array.push(ruby.qnil())?;
        array.push((!kind.is_empty()).then_some(kind))?;
        array.push(os_code)?;
        array.push(effect)?;
        array.push(transferred)?;
        array.push(lost)?;
        array.push(finished.data.map(|data| ruby.str_from_slice(data.as_slice())))?;
        Ok(Some(array))
    }
}

/// Ruby calls this when it loads the module.
#[magnus::init(name = "native")]
fn init(ruby: &Ruby) -> Result<(), magnus::Error> {
    let class = ruby.define_module("Charon")?.define_class("Native", ruby.class_object())?;
    class.undef_default_alloc_func();
    class.define_singleton_method("start", function!(Native::start, 2))?;
    class.define_method("take_pipe", method!(Native::take_pipe, 0))?;
    class.define_method("supports", method!(Native::supports, 1))?;
    class.define_method("open", method!(Native::open, 3))?;
    class.define_method("close_file", method!(Native::close_file, 2))?;
    class.define_method("read", method!(Native::read, 4))?;
    class.define_method("write", method!(Native::write, 4))?;
    class.define_method("sleep", method!(Native::sleep, 2))?;
    class.define_method("cancel", method!(Native::cancel, 1))?;
    class.define_method("shutdown", method!(Native::shutdown, 0))?;
    class.define_method("take", method!(Native::take, 0))?;
    Ok(())
}
