//! The native module of the Ruby binding. `lib/charon.rb` puts the public interface over it.
//!
//! No method here waits for the system, because it would hold the lock of the Ruby VM. Completions
//! go into a queue, and a byte in a pipe tells a Ruby thread to take them. Ruby knows how to wait
//! for a pipe without its lock.

#![expect(missing_docs, reason = "`magnus::init` makes a public function without any")]

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use core::time::Duration;
use std::io::{PipeReader, PipeWriter, Write as _};
use std::os::fd::IntoRawFd;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread::{Builder, JoinHandle};

use charon::error::{Error, ErrorKind};
use charon::op::{CancelEffect, FailureEffect, Metadata, SyscallOpKind, TerminalOutcome};
use charon::process::FutexWord;
use charon_c::host::{
    self, Address, ChildId, Compute, FileId, FileRequest, Finished, Host, HostError, Input,
    Operation, OperationId, Output, PipeServer, Settings, file_kind_name,
};
use magnus::{
    Class as _, Module as _, Object as _, RArray, RString, Ruby, TryConvert as _, function, method,
};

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

/// Family, port, number and bytes.
type RawAddress = (u32, u32, u32, RString);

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
    /// A file was closed for this tag.
    Closed(u64, Result<(), HostError>),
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

/// Close files, on a thread of its own.
fn close_files(host: &Host, work: &Receiver<(FileId, u64)>, queue: &Queue, wake: &PipeWriter) {
    while let Ok((file, tag)) = work.recv() {
        queue.push(Done::Closed(tag, host.detach(file)), wake);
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
    /// Gone after `shutdown`, which ends the thread that closes files.
    files: Mutex<Option<Sender<(FileId, u64)>>>,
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
    fn start(settings: Settings) -> Result<Self, Failure> {
        let config = settings.config()?;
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
            close_files(&files_host, &work, &files_queue, &wake_for_files);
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

    fn close_file(&self, file: FileId, tag: u64) -> Answer {
        let files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
        let sent = files.as_ref().is_some_and(|files| files.send((file, tag)).is_ok());
        answer(if sent { Ok(0) } else { Err(HostError::Closed) })
    }
}

/// A number of 32 bits that operations wait on.
#[magnus::wrap(class = "Charon::Word", free_immediately)]
struct Word(FutexWord);

impl Word {
    fn new(value: u32) -> Self {
        Self(FutexWord::new(value))
    }

    fn value(&self) -> u32 {
        self.0.load(Ordering::Acquire)
    }

    fn set(&self, value: u32) {
        self.0.store(value, Ordering::Release);
    }

    fn add(&self, number: u32) -> u32 {
        self.0.fetch_add(number, Ordering::AcqRel)
    }
}

/// The directory where a path starts, or 0, and the path.
type Place = (u64, RString);

impl Native {
    fn start(
        (capacity, workers, ring_entries, stream_buffer_size): (u32, u32, u32, u32),
        (elastic_workers, stream_buffers): (u32, u32),
        (elastic_idle_ms, release_grace_ms): (u32, u32),
        quirks: Vec<String>,
        backends: Vec<String>,
    ) -> (Option<Self>, Option<String>, i32) {
        let start = || {
            Running::start(Settings {
                capacity,
                workers,
                quirks: host::quirks(quirks)?,
                backends: host::backends(backends)?,
                ring_entries,
                elastic_workers,
                elastic_idle_ms,
                release_grace_ms,
                stream_buffers,
                stream_buffer_size,
            })
        };
        match start() {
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

    fn close_file(&self, file: u64, tag: u64) -> Answer {
        self.0.close_file(FileId(file), tag)
    }

    /// Start the operation with the C function's name, which takes the same numbers: offset,
    /// length and flags. An open file is a place without a path.
    #[expect(clippy::needless_pass_by_value, reason = "magnus converts arguments by value")]
    fn file(
        &self,
        name: String,
        first: Place,
        second: Place,
        (offset, len, flags): (u64, u64, u32),
        data: RString,
        tag: u64,
    ) -> Answer {
        let request = FileRequest {
            file: first.0,
            directory: second.0,
            path: &first.1.to_bytes(),
            second: &second.1.to_bytes(),
            offset,
            len,
            flags,
            data: &data.to_bytes(),
            ..FileRequest::default()
        };
        #[expect(unsafe_code, reason = "Ruby has no word for a method that needs a promise")]
        let operation = if name.starts_with("unsafe_") {
            // SAFETY: the method of Ruby has this name too, and its caller vouches for the command.
            unsafe { request.vouched(&name) }
        } else {
            request.operation(&name)
        };
        match operation {
            Ok(operation) => self.submit(operation, tag),
            Err(error) => answer(Err(error)),
        }
    }

    /// Start the function of the C API with this name without `charon_`. The parts are the data, key,
    /// nonce, associated bytes, info and signature.
    #[expect(clippy::needless_pass_by_value, reason = "magnus converts arguments by value")]
    fn compute(
        &self,
        name: String,
        algorithm: u32,
        der: bool,
        number: u64,
        parts: [RString; 6],
        tag: u64,
    ) -> Answer {
        let [data, key, nonce, associated, info, signature] = parts.map(RString::to_bytes);
        let input = Input {
            algorithm,
            der,
            number,
            data: &data,
            key: &key,
            nonce: &nonce,
            associated: &associated,
            info: &info,
            signature: &signature,
        };
        match Compute::named(&name).and_then(|compute| input.operation(compute)) {
            Ok(operation) => self.submit(operation, tag),
            Err(error) => answer(Err(error)),
        }
    }

    /// Send a datagram with details: a source as text, and an interface, the size of a segment, the
    /// flags and a time.
    #[expect(clippy::needless_pass_by_value, reason = "magnus converts arguments by value")]
    fn send_message(
        &self,
        socket: u64,
        (flags, port, number, address): RawAddress,
        data: RString,
        source: RString,
        details: Vec<u64>,
        tag: u64,
    ) -> Answer {
        let request = FileRequest {
            file: socket,
            offset: port.into(),
            len: number.into(),
            flags,
            data: &address.to_bytes(),
            second: &data.to_bytes(),
            path: &source.to_bytes(),
            files: &details,
            ..FileRequest::default()
        };
        match request.operation("send_message") {
            Ok(operation) => self.submit(operation, tag),
            Err(error) => answer(Err(error)),
        }
    }

    /// Send open files and a byte over a socket.
    #[expect(clippy::needless_pass_by_value, reason = "magnus converts arguments by value")]
    fn send_files(&self, socket: u64, marker: u32, files: Vec<u64>, tag: u64) -> Answer {
        let request =
            FileRequest { file: socket, flags: marker, files: &files, ..FileRequest::default() };
        match request.operation("send_files") {
            Ok(operation) => self.submit(operation, tag),
            Err(error) => answer(Err(error)),
        }
    }

    /// Start a program with blocks of arguments and variables, and three files or 0.
    #[expect(clippy::needless_pass_by_value, reason = "magnus converts arguments by value")]
    fn spawn(
        &self,
        program: RString,
        directory: RString,
        (arguments, environment): (RString, RString),
        files: Vec<u64>,
        flags: u32,
        tag: u64,
    ) -> Answer {
        let request = FileRequest {
            path: &program.to_bytes(),
            second: &directory.to_bytes(),
            data: &arguments.to_bytes(),
            environment: &environment.to_bytes(),
            files: &files,
            flags,
            ..FileRequest::default()
        };
        match request.operation("spawn") {
            Ok(operation) => self.submit(operation, tag),
            Err(error) => answer(Err(error)),
        }
    }

    /// Send the signal with this number of the C API to a child, or forget the child for 0.
    fn signal_child(&self, child: u64, signal: u32) -> Answer {
        let (host, child) = (&self.0.host, ChildId(child));
        let done = match signal {
            0 => host.release(child),
            signal => host::child_signal(signal).and_then(|by| host.signal(child, by)),
        };
        answer(done.map(|()| 0))
    }

    /// Reserve address space. `kind` is a number of the C API.
    fn reserve(&self, granule: usize, count: u32, kind: u32) -> Answer {
        let host = &self.0.host;
        let made = host::backing(kind).and_then(|kind| host.reserve_memory(granule, count, kind));
        answer(made.map(|id| id.0))
    }

    /// Create a server end of a named pipe of Windows.
    #[expect(clippy::needless_pass_by_value, reason = "magnus converts arguments by value")]
    fn pipe_server(&self, name: String, read: bool, write: bool, first: bool) -> Answer {
        let made = self.0.host.pipe_server(&name, PipeServer { read, write, first });
        answer(made.map(|file| file.0))
    }

    fn word_wait(&self, word: &Word, expected: u32, tag: u64) -> Answer {
        self.submit(Operation::WaitWord { word: word.0.clone(), expected }, tag)
    }

    fn word_wake(&self, word: &Word, most: u32, tag: u64) -> Answer {
        self.submit(Operation::WakeWord { word: word.0.clone(), most }, tag)
    }

    fn submit(&self, operation: Operation, tag: u64) -> Answer {
        answer(self.0.host.submit(operation, tag).map(|id| id.0))
    }

    fn read(&self, file: u64, offset: Option<u64>, len: usize, tag: u64) -> Answer {
        self.submit(Operation::Read { file: FileId(file), offset, len }, tag)
    }

    fn write(&self, file: u64, offset: Option<u64>, data: RString, tag: u64) -> Answer {
        match host::copy(&data.to_bytes()) {
            Ok(data) => self.submit(Operation::Write { file: FileId(file), offset, data }, tag),
            Err(error) => answer(Err(error)),
        }
    }

    #[expect(clippy::needless_pass_by_value, reason = "magnus converts an array by value")]
    fn read_vectored(&self, file: u64, offset: Option<u64>, lens: Vec<usize>, tag: u64) -> Answer {
        match host::read_vectored(FileId(file), offset, &lens) {
            Ok(operation) => self.submit(operation, tag),
            Err(error) => answer(Err(error)),
        }
    }

    fn write_vectored(
        &self,
        file: u64,
        offset: Option<u64>,
        parts: RArray,
        tag: u64,
    ) -> Result<Answer, magnus::Error> {
        let mut data = Vec::new();
        for part in parts {
            let part = RString::try_convert(part)?;
            match host::copy(&part.to_bytes()) {
                Ok(copy) => data.push(copy),
                Err(error) => return Ok(answer(Err(error))),
            }
        }
        Ok(self.submit(Operation::WriteVectored { file: FileId(file), offset, data }, tag))
    }

    /// `from` and `to` are a file and an offset.
    fn copy_range(
        &self,
        from: (u64, Option<u64>),
        to: (u64, Option<u64>),
        len: u32,
        tag: u64,
    ) -> Answer {
        let copy = Operation::CopyRange {
            from: FileId(from.0),
            from_offset: from.1,
            to: FileId(to.0),
            to_offset: to.1,
            len,
        };
        self.submit(copy, tag)
    }

    /// `from` and `to` are a file and an offset.
    fn splice(
        &self,
        from: (u64, Option<u64>),
        to: (u64, Option<u64>),
        len: u32,
        tag: u64,
    ) -> Answer {
        let splice = Operation::Splice {
            from: FileId(from.0),
            from_offset: from.1,
            to: FileId(to.0),
            to_offset: to.1,
            len,
        };
        self.submit(splice, tag)
    }

    /// `from` and `to` are a file and an offset.
    fn transfer(
        &self,
        from: (u64, Option<u64>),
        to: (u64, Option<u64>),
        len: u32,
        tag: u64,
    ) -> Answer {
        let transfer = Operation::Transfer {
            from: FileId(from.0),
            from_offset: from.1,
            to: FileId(to.0),
            to_offset: to.1,
            len,
        };
        self.submit(transfer, tag)
    }

    fn tee(&self, from: u64, to: u64, len: u32, tag: u64) -> Answer {
        self.submit(Operation::Tee { from: FileId(from), to: FileId(to), len }, tag)
    }

    /// What divides offsets, what divides sizes, and the limit, or the kind of error.
    /// The family, port, number and bytes of the address of a socket or of its peer.
    fn address(
        ruby: &Ruby,
        native: &Self,
        socket: u64,
        peer: bool,
    ) -> (Option<RawAddress>, Option<String>, i32) {
        let found = native.0.host.socket_name(FileId(socket), peer);
        match found.and_then(|name| Address::try_from(&name)) {
            Ok(address) => (Some(raw(ruby, &address)), None, 0),
            Err(error) => {
                let Failure(kind, os_code) = error.into();
                (None, Some(kind), os_code)
            }
        }
    }

    fn direct_alignment(&self, file: u64) -> (Option<(u64, u64, u64)>, Option<String>, i32) {
        match self.0.host.alignment(FileId(file)) {
            Ok(found) => (Some(found.into()), None, 0),
            Err(error) => {
                let Failure(kind, os_code) = error.into();
                (None, Some(kind), os_code)
            }
        }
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

    fn cancel_tag(&self, tag: u64) {
        self.0.host.cancel_tag(tag).ok();
    }

    /// Bound the operation before it in a chain.
    fn deadline(&self, seconds: f64, tag: u64) -> Answer {
        let time = Duration::try_from_secs_f64(seconds).unwrap_or(Duration::MAX);
        self.submit(Operation::Deadline(time), tag)
    }

    /// Collect what this thread submits from now on, until `end_chain`.
    fn begin_chain(&self) -> Answer {
        answer(self.0.host.collect().map(|()| 0))
    }

    /// Start what this thread submitted, or forget it. Give the tags, and what went wrong.
    fn end_chain(&self, start: bool) -> (Vec<u64>, Option<String>, i32) {
        let (tags, started) = self.0.host.end_collection(start);
        let (_, kind, os_code) = answer(started.map(|()| 0));
        (tags, kind, os_code)
    }

    /// Let a stream give more items. It may have ended already.
    fn credit(&self, operation: u64, items: u32) {
        self.0.host.credit(OperationId(operation), items).ok();
    }

    fn shutdown(&self) {
        self.0.shutdown();
    }

    /// The next completion, or nil: tag, number of the file, kind of error, system's code, effect,
    /// transferred, lost and data. In place of data are metadata, a list of parts, the number of
    /// the end of a pipe to write, a list of addresses, the byte and the numbers of files, or a datagram: its data, whether it was
    /// longer, and its sender, or "child" with its number and that of the system, or "exit" with the
    /// code and the signal. At last whether the operation is a stream that goes on.
    fn take(ruby: &Ruby, native: &Self) -> Result<Option<RArray>, magnus::Error> {
        let Some(done) = ({ native.0.queue.lock().pop_front() }) else { return Ok(None) };
        let array = ruby.ary_new_capa(9);
        let finished = match done {
            Done::Operation(finished) => finished,
            Done::Closed(tag, result) => {
                let (_, kind, os_code) = answer(result.map(|()| 0));
                array.push(tag)?;
                array.push(ruby.qnil())?;
                array.push(kind)?;
                array.push(os_code)?;
                array.push("none")?;
                array.push(0)?;
                array.push(0)?;
                array.push(ruby.qnil())?;
                array.push(false)?;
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
        let (file, writer) = finished.output.files();
        array.push(file.map(|file| file.0))?;
        array.push((!kind.is_empty()).then_some(kind))?;
        array.push(os_code)?;
        array.push(effect)?;
        array.push(transferred)?;
        array.push(lost)?;
        if let Output::Metadata(found) = &finished.output {
            array.push(described(ruby, found)?)?;
        } else if let Output::Value(value) = finished.output {
            array.push(value)?;
        } else if let Some((one, other)) = finished.output.child() {
            let what = if let Output::Child(..) = finished.output { "child" } else { "exit" };
            array.push((what, one, other))?;
        } else if let Some(writer) = writer {
            array.push(writer.0)?;
        } else if let Output::Datagram { bytes, message } = &finished.output {
            let sender = addresses(ruby, &finished.output)?.into_iter().next();
            let details = finished.output.datagram().map_err(|error| {
                magnus::Error::new(ruby.exception_no_mem_error(), Failure::from(error).0)
            })?;
            let details = details.map(|(numbers, address)| {
                (numbers.to_vec(), address.map(|address| raw(ruby, &address)))
            });
            let data = ruby.str_from_slice(bytes.as_slice());
            array.push((data, message.payload_truncated, sender, details))?;
        } else if let Output::Files { marker, files } = &finished.output {
            let files: Vec<u64> = files.iter().map(|file| file.0).collect();
            array.push((*marker, files))?;
        } else if let Output::Addresses(_) = finished.output {
            array.push(ruby.ary_from_iter(addresses(ruby, &finished.output)?))?;
        } else if !finished.output.parts().is_empty() {
            let parts = finished.output.parts().iter();
            array
                .push(ruby.ary_from_iter(parts.map(|part| ruby.str_from_slice(part.as_slice()))))?;
        } else {
            array.push(finished.output.bytes().map(|data| ruby.str_from_slice(data)))?;
        }
        array.push(finished.more)?;
        Ok(Some(array))
    }
}

fn raw(ruby: &Ruby, address: &Address<Vec<u8>>) -> RawAddress {
    (address.family, address.port, address.number, ruby.str_from_slice(&address.bytes))
}

fn addresses(ruby: &Ruby, output: &Output) -> Result<Vec<RawAddress>, magnus::Error> {
    let found = output.raw_addresses().map_err(|error| {
        magnus::Error::new(ruby.exception_no_mem_error(), Failure::from(error).0)
    })?;
    Ok(found.iter().map(|address| raw(ruby, address)).collect())
}

/// The members of `Charon::Metadata`, and the time as seconds and nanoseconds.
fn described(ruby: &Ruby, found: &Metadata) -> Result<RArray, magnus::Error> {
    let array = ruby.ary_new_capa(6);
    array.push(found.kind.map(file_kind_name))?;
    array.push(found.permissions)?;
    array.push(found.size)?;
    array.push(found.links)?;
    array.push(found.inode)?;
    array.push(found.modified.map(|time| (time.seconds, time.nanoseconds)))?;
    Ok(array)
}

/// Ruby calls this when it loads the module.
#[magnus::init(name = "native")]
fn init(ruby: &Ruby) -> Result<(), magnus::Error> {
    let word = ruby.define_module("Charon")?.define_class("Word", ruby.class_object())?;
    word.undef_default_alloc_func();
    word.define_singleton_method("new", function!(Word::new, 1))?;
    word.define_method("value", method!(Word::value, 0))?;
    word.define_method("value=", method!(Word::set, 1))?;
    word.define_method("add", method!(Word::add, 1))?;
    let class = ruby.define_module("Charon")?.define_class("Native", ruby.class_object())?;
    class.undef_default_alloc_func();
    class.define_singleton_method("start", function!(Native::start, 5))?;
    class.define_method("take_pipe", method!(Native::take_pipe, 0))?;
    class.define_method("supports", method!(Native::supports, 1))?;
    class.define_method("file", method!(Native::file, 6))?;
    class.define_method("compute", method!(Native::compute, 6))?;
    class.define_method("close_file", method!(Native::close_file, 2))?;
    class.define_method("send_message", method!(Native::send_message, 6))?;
    class.define_method("send_files", method!(Native::send_files, 4))?;
    class.define_method("spawn", method!(Native::spawn, 6))?;
    class.define_method("signal_child", method!(Native::signal_child, 2))?;
    class.define_method("reserve", method!(Native::reserve, 3))?;
    class.define_method("pipe_server", method!(Native::pipe_server, 4))?;
    class.define_method("word_wait", method!(Native::word_wait, 3))?;
    class.define_method("word_wake", method!(Native::word_wake, 3))?;
    class.define_method("read", method!(Native::read, 4))?;
    class.define_method("write", method!(Native::write, 4))?;
    class.define_method("read_vectored", method!(Native::read_vectored, 4))?;
    class.define_method("write_vectored", method!(Native::write_vectored, 4))?;
    class.define_method("copy_range", method!(Native::copy_range, 4))?;
    class.define_method("splice", method!(Native::splice, 4))?;
    class.define_method("transfer", method!(Native::transfer, 4))?;
    class.define_method("tee", method!(Native::tee, 4))?;
    class.define_method("address", method!(Native::address, 2))?;
    class.define_method("direct_alignment", method!(Native::direct_alignment, 1))?;
    class.define_method("sleep", method!(Native::sleep, 2))?;
    class.define_method("cancel", method!(Native::cancel, 1))?;
    class.define_method("cancel_tag", method!(Native::cancel_tag, 1))?;
    class.define_method("deadline", method!(Native::deadline, 2))?;
    class.define_method("begin_chain", method!(Native::begin_chain, 0))?;
    class.define_method("end_chain", method!(Native::end_chain, 1))?;
    class.define_method("credit", method!(Native::credit, 2))?;
    class.define_method("shutdown", method!(Native::shutdown, 0))?;
    class.define_method("take", method!(Native::take, 0))?;
    Ok(())
}
