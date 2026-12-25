//! The native module `charon._native`. The Python package puts the public interface over it.

extern crate alloc;

use core::sync::atomic::Ordering;
use core::time::Duration;
use std::fs::OpenOptions;
use std::path::PathBuf;
use std::time::Instant;

use charon::buf::{Heap, IoBuf};
use charon::error::{Error, ErrorKind};
use charon::op::{CancelEffect, FailureEffect, SyscallOpKind, TerminalOutcome};
use charon::process::FutexWord;
use charon::state::Unsubmitted;
use charon_c::host::{
    self, Address, ChildId, FileId, Finished, Host, HostError, Operation, OperationId, Output,
    PipeServer, Settings,
};
use pyo3::buffer::PyBuffer;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

mod files;

use files::Metadata;

/// How long a wait goes on before it lets Python handle signals.
const SIGNALS: Duration = Duration::from_millis(100);

/// The exception that `charon.errors` has for this kind.
fn raise(py: Python<'_>, kind: &str, os_code: i32) -> PyErr {
    let made = py
        .import("charon.errors")
        .and_then(|errors| errors.getattr("make"))
        .and_then(|make| make.call1((kind, os_code)));
    made.map_or_else(|error| error, PyErr::from_value)
}

fn failure(py: Python<'_>, error: HostError) -> PyErr {
    match error {
        HostError::Engine(error) => raise(py, &format!("{:?}", error.kind()), error.os_code()),
        HostError::Closed => raise(py, "Closed", 0),
    }
}

/// The bytes of a Python object in memory of the library.
fn copied(py: Python<'_>, data: &PyBuffer<u8>) -> PyResult<IoBuf<Heap, Unsubmitted>> {
    let room = IoBuf::try_heap_zeroed(data.item_count());
    let mut bytes = room.map_err(|error| failure(py, error.into()))?;
    bytes.set_len(data.item_count());
    data.copy_to_slice(py, bytes.as_mut_slice())?;
    Ok(bytes)
}

/// The family, port, number and bytes of an address.
type RawAddress = (u32, u32, u32, Py<PyBytes>);

fn raw(py: Python<'_>, address: &Address<Vec<u8>>) -> RawAddress {
    let bytes = PyBytes::new(py, &address.bytes).unbind();
    (address.family, address.port, address.number, bytes)
}

type RawSignal = (u32, bool, i32, u32, u32, i32, u64);

/// How one operation ended, or what a stream gave so far.
#[pyclass(frozen, get_all, module = "charon._native")]
struct Completion {
    tag: u64,
    /// "completed", "canceled" or "failed".
    outcome: &'static str,
    /// What it did although it did not complete: "none", "partial", "committed" or "uncertain".
    effect: &'static str,
    transferred: u32,
    lost: u32,
    /// The exception's kind and the system's code, if it failed.
    error: Option<(String, i32)>,
    /// The bytes that a read returned.
    data: Option<Py<PyBytes>>,
    /// The parts that a vectored read returned.
    parts: Option<Vec<Py<PyBytes>>>,
    /// The number of a file that was opened, or of the end of a pipe to read.
    file: Option<u64>,
    /// The number of the end of a pipe to write.
    second: Option<u64>,
    /// The numbers of files that a message brought.
    files: Vec<u64>,
    /// What a file is ready for, 1 if a datagram was longer, or the byte that came with files.
    value: Option<u64>,
    /// The addresses of a host, or the sender of a datagram.
    addresses: Vec<RawAddress>,
    metadata: Option<Py<Metadata>>,
    /// The number of a child and that of the system, or its exit code and the signal that ended it.
    child: Option<(u64, u64)>,
    /// A signal, whether the rest is known, its code, its sender and that one's user, and its value
    /// as an integer and as a pointer.
    signal: Option<RawSignal>,
    /// The operation is a stream that goes on.
    more: bool,
}

impl Completion {
    fn new(py: Python<'_>, finished: &Finished) -> PyResult<Self> {
        let (outcome, effect, transferred, lost) = match finished.outcome {
            TerminalOutcome::Completed(moved) => ("completed", "none", moved, 0),
            TerminalOutcome::Canceled(effect) => {
                let (effect, transferred, lost) = match effect {
                    CancelEffect::NoEffect => ("none", 0, 0),
                    CancelEffect::Partial(moved) => ("partial", moved.get(), 0),
                    CancelEffect::PartialLoss { transferred, lost } => {
                        ("partial", transferred, lost.get())
                    }
                    CancelEffect::Committed => ("committed", 0, 0),
                    CancelEffect::Uncertain => ("uncertain", 0, 0),
                };
                ("canceled", effect, transferred, lost)
            }
            TerminalOutcome::Failed { effect, .. } => {
                let (effect, transferred, lost) = match effect {
                    FailureEffect::NoEffect => ("none", 0, 0),
                    FailureEffect::Partial(moved) => ("partial", moved.get(), 0),
                    FailureEffect::PartialLoss { transferred, lost } => {
                        ("partial", transferred, lost.get())
                    }
                    FailureEffect::Uncertain => ("uncertain", 0, 0),
                };
                ("failed", effect, transferred, lost)
            }
        };
        let error = match finished.outcome {
            TerminalOutcome::Failed { error, .. } => {
                Some((format!("{:?}", error.kind()), error.os_code()))
            }
            TerminalOutcome::Completed(_) | TerminalOutcome::Canceled(_) => None,
        };
        let data = finished.output.bytes().map(|data| PyBytes::new(py, data).unbind());
        let (file, second) = finished.output.files();
        let value = match finished.output {
            Output::Value(value) => Some(value),
            Output::Datagram { truncated, .. } => Some(u64::from(truncated)),
            Output::Files { marker, .. } => marker.map(u64::from),
            Output::None
            | Output::Bytes(_)
            | Output::Item(_)
            | Output::Secret(_)
            | Output::Digest(_)
            | Output::Parts(_)
            | Output::File(_)
            | Output::Pipe(..)
            | Output::Metadata(_)
            | Output::Addresses(_)
            | Output::Child(..)
            | Output::Exit(_)
            | Output::Signal(_) => None,
        };
        let addresses = finished.output.raw_addresses().map_err(|error| failure(py, error))?;
        let metadata = if let Output::Metadata(found) = &finished.output {
            Some(Py::new(py, Metadata::from(found))?)
        } else {
            None
        };
        let parts = finished.output.parts();
        let parts = (!parts.is_empty())
            .then(|| parts.iter().map(|part| PyBytes::new(py, part.as_slice()).unbind()).collect());
        let tag = finished.tag;
        Ok(Self {
            tag,
            outcome,
            effect,
            transferred,
            lost,
            error,
            data,
            parts,
            file: file.map(|file| file.0),
            second: second.map(|file| file.0),
            files: finished.output.received().iter().map(|file| file.0).collect(),
            value,
            addresses: addresses.iter().map(|address| raw(py, address)).collect(),
            metadata,
            child: finished.output.child(),
            signal: finished.output.signal().map(|it| {
                (it.signal, it.known != 0, it.code, it.sender, it.sender_user, it.value, it.pointer)
            }),
            more: finished.more,
        })
    }
}

/// An engine on a thread of its own.
#[pyclass(frozen, module = "charon._native")]
struct Engine {
    /// Taken only by `Drop`.
    host: Option<Host>,
}

impl Engine {
    fn host(&self) -> Result<&Host, HostError> {
        self.host.as_ref().ok_or(HostError::Closed)
    }

    /// Run a request without holding the interpreter, which the engine's workers may need.
    fn ask<T: Send>(
        &self,
        py: Python<'_>,
        request: impl FnOnce(&Host) -> Result<T, HostError> + Send,
    ) -> PyResult<T> {
        py.detach(|| self.host().and_then(request)).map_err(|error| failure(py, error))
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // The host waits for its workers. One of them may run Python code, so this thread must
        // not hold the interpreter meanwhile.
        let host = self.host.take();
        Python::attach(|py| py.detach(|| drop(host)));
    }
}

#[pymethods]
impl Engine {
    #[new]
    #[pyo3(signature = (*, capacity, workers, quirks, backends, ring_entries, elastic_workers,
        elastic_idle_ms, release_grace_ms, stream_buffers, stream_buffer_size))]
    #[expect(clippy::too_many_arguments, reason = "the Python package names them")]
    fn new(
        py: Python<'_>,
        capacity: u32,
        workers: u32,
        quirks: Vec<String>,
        backends: Vec<String>,
        ring_entries: u32,
        elastic_workers: u32,
        elastic_idle_ms: u32,
        release_grace_ms: u32,
        stream_buffers: u32,
        stream_buffer_size: u32,
    ) -> PyResult<Self> {
        let settings = || {
            let settings = Settings {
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
            };
            settings.config()
        };
        let config = settings().map_err(|error| failure(py, error))?;
        let host = py.detach(|| Host::start(&config)).map_err(|error| failure(py, error))?;
        Ok(Self { host: Some(host) })
    }

    fn supports(&self, py: Python<'_>, name: &str) -> PyResult<bool> {
        let kind = SyscallOpKind::ALL.into_iter().find(|kind| format!("{kind:?}") == name);
        self.ask(py, |host| {
            let kind = kind.ok_or(HostError::Engine(Error::new(ErrorKind::NotFound)))?;
            Ok(host.supports(kind))
        })
    }

    #[expect(clippy::fn_params_excessive_bools, reason = "the Python package names them")]
    #[expect(clippy::too_many_arguments, reason = "the Python package names them")]
    fn open(
        &self,
        py: Python<'_>,
        path: PathBuf,
        read: bool,
        write: bool,
        create: bool,
        truncate: bool,
        exclusive: bool,
    ) -> PyResult<u64> {
        let mut options = OpenOptions::new();
        options.read(read).write(write).create(create).truncate(truncate).create_new(exclusive);
        self.ask(py, move |host| host.open(&path, &mut options)).map(|file| file.0)
    }

    fn pipe_server(
        &self,
        py: Python<'_>,
        name: &str,
        read: bool,
        write: bool,
        first: bool,
    ) -> PyResult<u64> {
        let server = PipeServer { read, write, first };
        self.ask(py, |host| host.pipe_server(name, server)).map(|file| file.0)
    }

    fn close(&self, py: Python<'_>, file: u64) -> PyResult<()> {
        self.ask(py, |host| host.detach(FileId(file)))
    }

    /// Send the signal with this number of the C API to a child.
    fn signal(&self, py: Python<'_>, child: u64, number: u32) -> PyResult<()> {
        self.ask(py, |host| host.signal(ChildId(child), host::child_signal(number)?))
    }

    fn release(&self, py: Python<'_>, child: u64) -> PyResult<()> {
        self.ask(py, |host| host.release(ChildId(child)))
    }

    /// Reserve address space. `kind` is a number of the C API.
    fn reserve(&self, py: Python<'_>, granule: usize, count: u32, kind: u32) -> PyResult<u64> {
        self.ask(py, |host| host.reserve_memory(granule, count, host::backing(kind)?))
            .map(|id| id.0)
    }

    /// Each of these returns the operation's number.
    fn read(
        &self,
        py: Python<'_>,
        file: u64,
        offset: Option<u64>,
        size: usize,
        tag: u64,
    ) -> PyResult<u64> {
        let file = FileId(file);
        let read = Operation::Read { file, offset, len: size };
        self.ask(py, |host| host.submit(read, tag)).map(|id| id.0)
    }

    #[expect(clippy::needless_pass_by_value, reason = "pyo3 extracts a buffer by value")]
    fn write(
        &self,
        py: Python<'_>,
        file: u64,
        offset: Option<u64>,
        data: PyBuffer<u8>,
        tag: u64,
    ) -> PyResult<u64> {
        let bytes = copied(py, &data)?;
        let file = FileId(file);
        let write = Operation::Write { file, offset, data: bytes };
        self.ask(py, |host| host.submit(write, tag)).map(|id| id.0)
    }

    #[expect(clippy::needless_pass_by_value, reason = "pyo3 extracts a list by value")]
    fn read_vectored(
        &self,
        py: Python<'_>,
        file: u64,
        offset: Option<u64>,
        sizes: Vec<usize>,
        tag: u64,
    ) -> PyResult<u64> {
        let read = host::read_vectored(FileId(file), offset, &sizes);
        let read = read.map_err(|error| failure(py, error.into()))?;
        self.ask(py, |host| host.submit(read, tag)).map(|id| id.0)
    }

    #[expect(clippy::needless_pass_by_value, reason = "pyo3 extracts a list by value")]
    fn write_vectored(
        &self,
        py: Python<'_>,
        file: u64,
        offset: Option<u64>,
        parts: Vec<PyBuffer<u8>>,
        tag: u64,
    ) -> PyResult<u64> {
        let data = parts.iter().map(|part| copied(py, part)).collect::<PyResult<_>>()?;
        let write = Operation::WriteVectored { file: FileId(file), offset, data };
        self.ask(py, |host| host.submit(write, tag)).map(|id| id.0)
    }

    #[expect(clippy::too_many_arguments, reason = "the Python package names them")]
    fn copy_range(
        &self,
        py: Python<'_>,
        source: u64,
        source_offset: Option<u64>,
        file: u64,
        offset: Option<u64>,
        size: u32,
        tag: u64,
    ) -> PyResult<u64> {
        let copy = Operation::CopyRange {
            from: FileId(source),
            from_offset: source_offset,
            to: FileId(file),
            to_offset: offset,
            len: size,
        };
        self.ask(py, |host| host.submit(copy, tag)).map(|id| id.0)
    }

    #[expect(clippy::too_many_arguments, reason = "the Python package names them")]
    fn splice(
        &self,
        py: Python<'_>,
        source: u64,
        source_offset: Option<u64>,
        file: u64,
        offset: Option<u64>,
        size: u32,
        tag: u64,
    ) -> PyResult<u64> {
        let splice = Operation::Splice {
            from: FileId(source),
            from_offset: source_offset,
            to: FileId(file),
            to_offset: offset,
            len: size,
        };
        self.ask(py, |host| host.submit(splice, tag)).map(|id| id.0)
    }

    #[expect(clippy::too_many_arguments, reason = "the Python package names them")]
    fn transfer(
        &self,
        py: Python<'_>,
        source: u64,
        source_offset: Option<u64>,
        file: u64,
        offset: Option<u64>,
        size: u32,
        tag: u64,
    ) -> PyResult<u64> {
        let transfer = Operation::Transfer {
            from: FileId(source),
            from_offset: source_offset,
            to: FileId(file),
            to_offset: offset,
            len: size,
        };
        self.ask(py, |host| host.submit(transfer, tag)).map(|id| id.0)
    }

    fn tee(&self, py: Python<'_>, source: u64, file: u64, size: u32, tag: u64) -> PyResult<u64> {
        let tee = Operation::Tee { from: FileId(source), to: FileId(file), len: size };
        self.ask(py, |host| host.submit(tee, tag)).map(|id| id.0)
    }

    /// What divides offsets, what divides sizes, and the limit, or zeros.
    fn direct_alignment(&self, py: Python<'_>, file: u64) -> PyResult<[u64; 3]> {
        self.ask(py, |host| host.alignment(FileId(file)))
    }

    /// The family, port, number and bytes of the address of a socket or of its peer.
    fn address(&self, py: Python<'_>, socket: u64, peer: bool) -> PyResult<RawAddress> {
        let found =
            self.ask(py, |host| Address::try_from(&host.socket_name(FileId(socket), peer)?))?;
        Ok(raw(py, &found))
    }

    fn sleep(&self, py: Python<'_>, time: Duration, tag: u64) -> PyResult<u64> {
        self.ask(py, |host| host.submit(Operation::Sleep(time), tag)).map(|id| id.0)
    }

    fn word_wait(&self, py: Python<'_>, word: &Word, expected: u32, tag: u64) -> PyResult<u64> {
        let wait = Operation::WaitWord { word: word.0.clone(), expected };
        self.ask(py, |host| host.submit(wait, tag)).map(|id| id.0)
    }

    fn word_wake(&self, py: Python<'_>, word: &Word, most: u32, tag: u64) -> PyResult<u64> {
        let wake = Operation::WakeWord { word: word.0.clone(), most };
        self.ask(py, |host| host.submit(wake, tag)).map(|id| id.0)
    }

    /// Call `function()` on a worker. It must keep its result and its exception itself.
    fn offload(&self, py: Python<'_>, function: Py<PyAny>, tag: u64) -> PyResult<u64> {
        let call = move || {
            Python::attach(|py| {
                let called = function.call0(py);
                called.map_or_else(|error| error.write_unraisable(py, None), drop);
                drop(function);
            });
            0
        };
        let call = Operation::offload(call).map_err(|error| failure(py, error.into()))?;
        self.ask(py, |host| host.submit(call, tag)).map(|id| id.0)
    }

    fn cancel(&self, py: Python<'_>, operation: u64) -> PyResult<()> {
        self.ask(py, |host| host.cancel(OperationId(operation)))
    }

    fn cancel_tag(&self, py: Python<'_>, tag: u64) -> PyResult<()> {
        self.ask(py, |host| host.cancel_tag(tag))
    }

    /// Bound the operation before it in a chain.
    fn deadline(&self, py: Python<'_>, time: Duration, tag: u64) -> PyResult<u64> {
        self.ask(py, |host| host.submit(Operation::Deadline(time), tag)).map(|id| id.0)
    }

    /// Collect what this thread submits from now on, until `end_chain`.
    fn begin_chain(&self, py: Python<'_>) -> PyResult<()> {
        self.ask(py, Host::collect)
    }

    /// Start what this thread submitted, or forget it. Give the tags, and what went wrong.
    fn end_chain(&self, py: Python<'_>, start: bool) -> PyResult<(Vec<u64>, Option<PyErr>)> {
        let (tags, started) = self.ask(py, |host| Ok(host.end_collection(start)))?;
        Ok((tags, started.err().map(|error| failure(py, error))))
    }

    /// Let a stream give more items.
    fn stream_credit(&self, py: Python<'_>, operation: u64, items: u32) -> PyResult<()> {
        self.ask(py, |host| host.credit(OperationId(operation), items))
    }

    /// Take the next completion, or `None` after `limit`.
    fn wait(&self, py: Python<'_>, limit: Option<Duration>) -> PyResult<Option<Completion>> {
        let deadline = limit.and_then(|limit| Instant::now().checked_add(limit));
        loop {
            let left = deadline.map(|end| end.saturating_duration_since(Instant::now()));
            let turn = left.map_or(SIGNALS, |left| left.min(SIGNALS));
            match py.detach(|| self.host().and_then(|host| host.wait(Some(turn)))) {
                Ok(finished) => return Completion::new(py, &finished).map(Some),
                Err(HostError::Engine(error)) if error.kind() == ErrorKind::TimedOut => {}
                Err(error) => return Err(failure(py, error)),
            }
            py.check_signals()?;
            if left.is_some_and(|left| left <= turn) {
                return Ok(None);
            }
        }
    }

    fn shutdown(&self, py: Python<'_>) -> PyResult<()> {
        self.ask(py, |host| {
            host.shutdown();
            Ok(())
        })
    }
}

/// A number of 32 bits that operations wait on. It belongs to no engine: any thread may use it.
#[pyclass(frozen, module = "charon")]
struct Word(FutexWord);

#[pymethods]
impl Word {
    #[new]
    fn new(value: u32) -> Self {
        Self(FutexWord::new(value))
    }

    /// The number. Changing it wakes nobody: call `Engine.wake_word` after it.
    #[getter]
    fn value(&self) -> u32 {
        self.0.load(Ordering::Acquire)
    }

    #[setter]
    fn set_value(&self, value: u32) {
        self.0.store(value, Ordering::Release);
    }

    /// Add in one step, and return what it was before. After 2**32 - 1 comes 0.
    fn add(&self, number: u32) -> u32 {
        self.0.fetch_add(number, Ordering::AcqRel)
    }
}

/// Keep the signals with these numbers of the C API for `wait_signal`.
#[expect(clippy::needless_pass_by_value, reason = "pyo3 extracts a list by value")]
#[pyfunction]
fn block_signals(py: Python<'_>, numbers: Vec<u32>) -> PyResult<()> {
    host::signal_set(&numbers).and_then(host::block_signals).map_err(|error| failure(py, error))
}

#[pymodule(gil_used = false)]
mod _native {
    #[pymodule_export]
    use super::files::{Metadata, compute, start};
    #[pymodule_export]
    use super::{Completion, Engine, Word, block_signals};
}
