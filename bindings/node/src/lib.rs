//! The native module of the Node binding. `lib/index.ts` puts the public interface over it.

#![expect(missing_debug_implementations, reason = "only JavaScript sees these types")]
#![expect(clippy::must_use_candidate, reason = "only JavaScript calls these methods")]

extern crate alloc;

use alloc::collections::{BTreeMap, TryReserveError, VecDeque};
use alloc::sync::Arc;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::sync::atomic::Ordering;
use core::time::Duration;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread::{Builder, JoinHandle};

use charon::error::{Error, ErrorKind};
use charon::op::{CancelEffect, FailureEffect, Metadata as Found, SyscallOpKind, TerminalOutcome};
use charon::process::FutexWord;
use charon_c::ffi::{CHARON_ADDRESS_IPV4 as IPV4, CHARON_ADDRESS_IPV6 as IPV6};
use charon_c::host::{
    self, Address, ChildId, Compute, FileId, FileRequest, Finished, Host, HostError, Input,
    Operation, OperationId, Output, PipeServer, Settings, file_kind_name,
};
use napi::bindgen_prelude::{AsyncTask, BigInt, Either, Object, Uint8Array};
use napi::{Env, JsDeferred, Task};
use napi_derive::napi;

/// Why a call was refused.
#[napi(object, object_from_js = false)]
pub struct Refusal {
    /// The name of the kind of error.
    pub kind: String,
    /// The code of the system, or 0.
    pub os_code: i32,
}

impl From<HostError> for Refusal {
    fn from(error: HostError) -> Self {
        match error {
            HostError::Engine(error) => error.into(),
            HostError::Closed => Self { kind: String::from("Closed"), os_code: 0 },
        }
    }
}

impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        Self { kind: format!("{:?}", error.kind()), os_code: error.os_code() }
    }
}

/// The metadata of a file. What the system did not tell is absent.
#[napi(object, object_from_js = false)]
pub struct Metadata {
    /// What it is.
    pub kind: Option<String>,
    /// The permission bits.
    pub permissions: Option<u32>,
    /// The size in bytes.
    pub size: Option<BigInt>,
    /// The number of names.
    pub links: Option<u32>,
    /// Its number in the file system.
    pub inode: Option<BigInt>,
    /// The last change of the content, in seconds since 1970.
    pub modified_seconds: Option<i64>,
    /// The rest of that time.
    pub modified_nanoseconds: Option<u32>,
}

impl From<&Found> for Metadata {
    fn from(found: &Found) -> Self {
        Self {
            kind: found.kind.map(|kind| file_kind_name(kind).into()),
            permissions: found.permissions.map(u32::from),
            size: found.size.map(Into::into),
            links: found.links,
            inode: found.inode.map(Into::into),
            modified_seconds: found.modified.map(|time| time.seconds),
            modified_nanoseconds: found.modified.map(|time| time.nanoseconds),
        }
    }
}

/// The settings of an engine. 0 takes the default of a number.
#[napi(object, object_to_js = false)]
pub struct NativeSettings {
    /// The most operations and the most files.
    pub capacity: u32,
    /// Threads for calls that block.
    pub workers: u32,
    /// Names of quirks.
    pub quirks: Vec<String>,
    /// Names of backends.
    pub backends: Vec<String>,
    /// Submission entries of `io_uring`.
    pub ring_entries: u32,
    /// Threads that the engine may add.
    pub elastic_workers: u32,
    /// How long such a thread waits for work.
    pub elastic_idle_ms: u32,
    /// The longest wait for buffers at the end.
    pub release_grace_ms: u32,
    /// Buffers for streams that receive or read.
    pub stream_buffers: u32,
    /// The size of each.
    pub stream_buffer_size: u32,
}

impl NativeSettings {
    fn start(self) -> Result<Host, HostError> {
        let settings = Settings {
            capacity: self.capacity,
            workers: self.workers,
            quirks: host::quirks(self.quirks)?,
            backends: host::backends(self.backends)?,
            ring_entries: self.ring_entries,
            elastic_workers: self.elastic_workers,
            elastic_idle_ms: self.elastic_idle_ms,
            release_grace_ms: self.release_grace_ms,
            stream_buffers: self.stream_buffers,
            stream_buffer_size: self.stream_buffer_size,
        };
        Host::start(&settings.config()?)
    }
}

/// The arguments of any file operation. Each operation has the name of its C function without
/// `charon_`, and takes the same numbers.
#[napi(object, object_to_js = false)]
#[derive(Default)]
pub struct FileArguments {
    /// The file, or the open directory where `path` starts.
    pub file: Option<BigInt>,
    /// The open directory where the second path starts.
    pub directory: Option<BigInt>,
    /// The path.
    pub path: Option<String>,
    /// The new path, what a symbolic link says, or the name of an attribute.
    pub second: Option<String>,
    /// The start of a range.
    pub offset: Option<BigInt>,
    /// A length.
    pub size: Option<BigInt>,
    /// The flags or the mode.
    pub flags: Option<u32>,
    /// The value of an attribute.
    pub data: Option<Uint8Array>,
    /// The bytes of a command of io_uring.
    pub payload: Option<Uint8Array>,
    /// The files to send, or the standard files of a child.
    pub files: Option<Vec<BigInt>>,
    /// The variables of a child.
    pub environment: Option<Uint8Array>,
}

/// What to compute with. Each function of the C API says what it uses.
#[napi(object, object_to_js = false)]
#[derive(Default)]
pub struct ComputeArguments {
    /// The key is a DER record.
    pub der: Option<bool>,
    /// The length of the output, a seed, a level or a limit.
    pub number: Option<BigInt>,
    /// The input.
    pub data: Option<Uint8Array>,
    /// The key.
    pub key: Option<Uint8Array>,
    /// The nonce or the salt.
    pub nonce: Option<Uint8Array>,
    /// Bytes that are only protected.
    pub associated: Option<Uint8Array>,
    /// What the result is for.
    pub info: Option<Uint8Array>,
    /// The signature to verify.
    pub signature: Option<Uint8Array>,
}

/// The address of a socket in the numbers of the C API.
#[napi(object, object_from_js = false)]
pub struct NativeAddress {
    /// What kind of address it is.
    pub family: u32,
    /// The port.
    pub port: u32,
    /// The scope of an IPv6 address, or the identifier of a virtual machine.
    pub number: u32,
    /// The text of an IP address, or nothing.
    pub text: String,
    /// The bytes of a path or a name.
    pub bytes: Uint8Array,
}

/// The details of a datagram.
#[napi(object, object_from_js = false)]
pub struct NativeDatagram {
    /// The numbers of the C record `charon_datagram`, in their order.
    pub numbers: Vec<BigInt>,
    /// Where it was sent, if that is known.
    pub destination: Option<NativeAddress>,
}

impl From<Address<Vec<u8>>> for NativeAddress {
    fn from(Address { family, port, number, bytes }: Address<Vec<u8>>) -> Self {
        let text = if let Ok(ip) = <[u8; 4]>::try_from(bytes.as_slice())
            && family == IPV4
        {
            Ipv4Addr::from(ip).to_string()
        } else if let Ok(ip) = <[u8; 16]>::try_from(bytes.as_slice())
            && family == IPV6
        {
            Ipv6Addr::from(ip).to_string()
        } else {
            String::new()
        };
        Self { family, port, number, text, bytes: bytes.into() }
    }
}

/// How one operation ended, or an item of a stream.
#[napi(object, object_from_js = false)]
pub struct Completion {
    /// Absent if it completed.
    pub refusal: Option<Refusal>,
    /// What it did although it did not complete.
    #[napi(ts_type = "'none' | 'partial' | 'partialLoss' | 'committed' | 'uncertain'")]
    pub effect: String,
    /// Bytes that moved.
    pub transferred: u32,
    /// Bytes that are gone.
    pub lost: u32,
    /// The bytes that a read returned.
    pub data: Option<Uint8Array>,
    /// The parts that a vectored read returned.
    pub parts: Option<Vec<Uint8Array>>,
    /// The file that was opened, or the end of a pipe to read, maybe although the operation was
    /// canceled.
    pub file: Option<BigInt>,
    /// The end of a pipe to write.
    pub second: Option<BigInt>,
    /// The addresses of a host, or the sender of a datagram.
    pub addresses: Option<Vec<NativeAddress>>,
    /// What a socket reports of a datagram.
    pub datagram: Option<NativeDatagram>,
    /// The files that a message brought.
    pub files: Option<Vec<BigInt>>,
    /// What a file is ready for, 1 if a datagram was longer, or the byte that came with files.
    pub ready: Option<u32>,
    /// A checksum.
    pub value: Option<BigInt>,
    /// What `stat` found.
    pub metadata: Option<Metadata>,
    /// The number of a child and that of the system, or its exit code and the signal that ended
    /// it.
    pub child: Option<Vec<BigInt>>,
    /// The operation is a stream that goes on.
    pub more: bool,
}

fn canceled() -> Refusal {
    Error::new(ErrorKind::Canceled).into()
}

impl Completion {
    fn refused(refusal: Refusal, effect: &str) -> Self {
        let refusal = Some(refusal);
        let effect = effect.into();
        Self {
            refusal,
            effect,
            transferred: 0,
            lost: 0,
            data: None,
            parts: None,
            file: None,
            second: None,
            addresses: None,
            datagram: None,
            files: None,
            ready: None,
            value: None,
            metadata: None,
            child: None,
            more: false,
        }
    }

    fn new(finished: &Finished) -> Self {
        let (refusal, (effect, transferred, lost)) = match finished.outcome {
            TerminalOutcome::Completed(moved) => (None, ("none", moved, 0)),
            TerminalOutcome::Canceled(effect) => {
                let effect = match effect {
                    CancelEffect::NoEffect => ("none", 0, 0),
                    CancelEffect::Partial(moved) => ("partial", moved.get(), 0),
                    CancelEffect::PartialLoss { transferred, lost } => {
                        ("partialLoss", transferred, lost.get())
                    }
                    CancelEffect::Committed => ("committed", 0, 0),
                    CancelEffect::Uncertain => ("uncertain", 0, 0),
                };
                (Some(canceled()), effect)
            }
            TerminalOutcome::Failed { error, effect } => {
                let effect = match effect {
                    FailureEffect::NoEffect => ("none", 0, 0),
                    FailureEffect::Partial(moved) => ("partial", moved.get(), 0),
                    FailureEffect::PartialLoss { transferred, lost } => {
                        ("partialLoss", transferred, lost.get())
                    }
                    FailureEffect::Uncertain => ("uncertain", 0, 0),
                };
                (Some(error.into()), effect)
            }
        };
        let ready = match finished.output {
            Output::Value(value) => value.try_into().ok(),
            Output::Datagram { ref message, .. } => Some(u32::from(message.payload_truncated)),
            Output::Files { marker, .. } => marker.map(u32::from),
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
        let metadata =
            if let Output::Metadata(found) = &finished.output { Some(found.into()) } else { None };
        let (file, second) = finished.output.files();
        let effect = effect.into();
        let done = Self {
            refusal,
            effect,
            transferred,
            lost,
            data: None,
            parts: None,
            file: file.map(|file| file.0.into()),
            second: second.map(|file| file.0.into()),
            addresses: None,
            datagram: None,
            files: Some(finished.output.received().iter().map(|file| file.0.into()).collect()),
            ready,
            value: finished.output.value().map(BigInt::from),
            metadata,
            child: finished
                .output
                .child()
                .map(|(one, other)| [one, other].map(BigInt::from).into()),
            more: finished.more,
        };
        let data = finished.output.bytes().map(copied).transpose();
        let parts = finished.output.parts();
        let parts = (!parts.is_empty())
            .then(|| parts.iter().map(|part| copied(part.as_slice())).collect())
            .transpose();
        let details = finished.output.datagram();
        if let (Ok(data), Ok(parts), Ok(found), Ok(details)) =
            (data, parts, finished.output.raw_addresses(), details)
        {
            let addresses = Some(found.into_iter().map(Into::into).collect());
            let datagram = details.map(|(numbers, destination)| NativeDatagram {
                numbers: numbers.map(BigInt::from).into(),
                destination: destination.map(Into::into),
            });
            return Self { data, parts, addresses, datagram, ..done };
        }
        let refusal = Some(Error::new(ErrorKind::OutOfMemory).into());
        Self { refusal, effect: String::from("partialLoss"), lost: transferred, ..done }
    }
}

fn copied(read: &[u8]) -> Result<Uint8Array, TryReserveError> {
    let mut data = Vec::new();
    data.try_reserve_exact(read.len())?;
    data.extend_from_slice(read);
    Ok(data.into())
}

type Resolver = Box<dyn FnOnce(Env) -> napi::Result<Completion> + Send>;
type Deferred = JsDeferred<Completion, Resolver>;

/// Shuts the host down once neither JavaScript nor a running operation refers to it.
pub struct Handle(Arc<Host>);

impl Drop for Handle {
    fn drop(&mut self) {
        self.0.shutdown();
    }
}

/// What a stream gave and JavaScript has not taken.
struct Items {
    ready: VecDeque<Finished>,
    /// The promise of `next`. While there is one, nothing is ready.
    next: Option<Deferred>,
    /// The host has ended and gives no more.
    closed: bool,
    #[expect(dead_code, reason = "it keeps the engine running")]
    handle: Arc<Handle>,
}

/// The operations that have not ended, by tag. Each keeps the engine running.
#[derive(Default)]
struct Waiting {
    next: u64,
    operations: BTreeMap<u64, (Deferred, Arc<Handle>)>,
    /// Until JavaScript has taken the last completion.
    streams: BTreeMap<u64, Items>,
}

impl Waiting {
    const fn tag(&mut self) -> u64 {
        self.next = self.next.wrapping_add(1);
        self.next
    }
}

type Pending = Mutex<Waiting>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Nothing panics while it holds one of these locks.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[expect(clippy::disallowed_methods, reason = "small, and a `dyn` closure has no fallible box")]
fn resolve(deferred: Deferred, completion: impl FnOnce() -> Completion + Send + 'static) {
    deferred.resolve(Box::new(move |_| Ok(completion())));
}

/// Pass a completion on if it is of a stream, and return it otherwise.
fn give(pending: &Pending, finished: Finished) -> Option<Finished> {
    let mut waiting = lock(pending);
    let Some(items) = waiting.streams.get_mut(&finished.tag) else { return Some(finished) };
    let Some(next) = items.next.take() else {
        items.ready.push_back(finished);
        return None;
    };
    let ended = if finished.more { None } else { waiting.streams.remove(&finished.tag) };
    drop(waiting);
    resolve(next, move || {
        drop(ended);
        Completion::new(&finished)
    });
    None
}

/// Resolve the promises until the host has ended.
fn deliver(host: &Host, pending: &Pending) {
    while let Ok(finished) = host.wait(None) {
        let Some(finished) = give(pending, finished) else { continue };
        let waiting = lock(pending).operations.remove(&finished.tag);
        if let Some((deferred, handle)) = waiting {
            resolve(deferred, move || {
                drop(handle);
                Completion::new(&finished)
            });
        }
    }
    // Nothing is left here, unless the engine broke.
    while let Some((_, (deferred, handle))) = { lock(pending).operations.pop_first() } {
        resolve(deferred, move || {
            drop(handle);
            Completion::refused(HostError::Closed.into(), "uncertain")
        });
    }
    let mut waiting = lock(pending);
    for items in waiting.streams.values_mut() {
        items.closed = true;
        if let Some(next) = items.next.take() {
            resolve(next, || Completion::refused(HostError::Closed.into(), "uncertain"));
        }
    }
}

type Delivery = Arc<Mutex<Option<JoinHandle<()>>>>;

/// Wait until the thread that delivers has ended.
fn join(delivery: &Delivery) {
    let thread = lock(delivery).take();
    if let Some(thread) = thread {
        // It does not panic, and there would be nobody to tell.
        thread.join().ok();
    }
}

/// An operation. One that was refused has no number, and `ended` tells why.
#[napi(object, object_from_js = false)]
pub struct Started<'env> {
    /// Its number, for `cancel`, or 0 in a chain, whose operations get theirs later.
    pub operation: Option<BigInt>,
    /// Its tag, for `cancel_tag`.
    pub tag: BigInt,
    /// Resolves when it has ended, and never rejects.
    #[napi(ts_type = "Promise<Completion>")]
    pub ended: Object<'env>,
}

/// A stream that was accepted.
#[napi(object, object_from_js = false)]
pub struct StartedStream {
    /// Its number, for `cancel` and `stream_credit`.
    pub operation: BigInt,
    /// Its tag, for `next`.
    pub tag: BigInt,
}

/// An engine on a thread of its own. A second thread resolves the promises.
#[napi]
pub struct NativeEngine {
    handle: Arc<Handle>,
    pending: Arc<Pending>,
    delivery: Delivery,
}

fn number(value: &BigInt) -> u64 {
    value.get_u64().1
}

fn thrown(error: impl core::fmt::Display) -> napi::Error {
    napi::Error::from_reason(error.to_string())
}

#[expect(clippy::needless_pass_by_value, reason = "napi converts arguments by value")]
#[napi]
impl NativeEngine {
    /// Start an engine. The error's message is the name of its kind and the system's code.
    ///
    /// # Errors
    ///
    /// Those of [`Host::start`], and one if there is no thread.
    #[napi(constructor)]
    pub fn new(env: Env, settings: NativeSettings) -> napi::Result<Self> {
        let host = settings.start().map_err(|error| {
            let refusal = Refusal::from(error);
            thrown(format_args!("{} {}", refusal.kind, refusal.os_code))
        })?;
        let host = Arc::new(host);
        // From here on every early return shuts the host down.
        let handle = Arc::new(Handle(Arc::clone(&host)));
        let pending = Arc::new(Pending::default());
        let waiting = Arc::clone(&pending);
        #[expect(
            clippy::disallowed_methods,
            reason = "`join` waits for it, at the latest when the environment ends"
        )]
        let thread = Builder::new()
            .name(String::from("charon-node"))
            .spawn(move || deliver(&host, &waiting))
            .map_err(|error| thrown(format_args!("{:?} 0", error.kind())))?;
        let delivery = Arc::new(Mutex::new(Some(thread)));
        // A worker can be terminated with work in flight. No thread may outlive its environment.
        let ending = (Arc::downgrade(&handle), Arc::clone(&delivery));
        env.add_env_cleanup_hook(ending, |(handle, delivery)| {
            if let Some(handle) = handle.upgrade() {
                handle.0.shutdown();
            }
            join(&delivery);
        })?;
        Ok(Self { handle, pending, delivery })
    }

    /// Whether the engine runs an operation. Undefined for a name that charon does not have.
    #[napi]
    pub fn supports(&self, name: String) -> Option<bool> {
        let kind = SyscallOpKind::ALL.into_iter().find(|kind| format!("{kind:?}") == name)?;
        Some(self.handle.0.supports(kind))
    }

    fn start<'env>(
        &self,
        env: &'env Env,
        operation: Result<Operation, HostError>,
    ) -> napi::Result<Started<'env>> {
        let (deferred, ended) = env.create_deferred::<Completion, Resolver>()?;
        // Before the submission, because the completion may come before it returns.
        let tag = {
            let mut waiting = lock(&self.pending);
            let tag = waiting.tag();
            waiting.operations.insert(tag, (deferred, Arc::clone(&self.handle)));
            tag
        };
        let submitted = operation.and_then(|operation| self.handle.0.submit(operation, tag));
        let operation = match submitted {
            Ok(id) => Some(id.0.into()),
            Err(error) => {
                let waiting = lock(&self.pending).operations.remove(&tag);
                if let Some((deferred, _)) = waiting {
                    resolve(deferred, move || Completion::refused(error.into(), "none"));
                }
                None
            }
        };
        Ok(Started { operation, tag: tag.into(), ended })
    }

    /// Start an operation with several completions, by the name of its C function without `charon_`.
    #[napi]
    pub fn stream(
        &self,
        name: String,
        file: BigInt,
        credit: u32,
    ) -> Either<StartedStream, Refusal> {
        let request =
            FileRequest { file: number(&file), len: credit.into(), ..FileRequest::default() };
        let handle = Arc::clone(&self.handle);
        let items = Items { ready: VecDeque::new(), next: None, closed: false, handle };
        // Before the submission, because the first item may come before it returns.
        let tag = {
            let mut waiting = lock(&self.pending);
            let tag = waiting.tag();
            waiting.streams.insert(tag, items);
            tag
        };
        let submitted =
            request.operation(&name).and_then(|operation| self.handle.0.submit(operation, tag));
        match submitted {
            Ok(id) => Either::A(StartedStream { operation: id.0.into(), tag: tag.into() }),
            Err(error) => {
                lock(&self.pending).streams.remove(&tag);
                Either::B(error.into())
            }
        }
    }

    /// The next completion of a stream. Call it again once that has resolved, until one has no
    /// `more`.
    ///
    /// # Errors
    ///
    /// Only if Node cannot make a promise.
    #[napi(ts_return_type = "Promise<Completion>")]
    pub fn next<'env>(&self, env: &'env Env, tag: BigInt) -> napi::Result<Object<'env>> {
        let (deferred, item) = env.create_deferred::<Completion, Resolver>()?;
        let tag = number(&tag);
        let mut waiting = lock(&self.pending);
        let items = waiting.streams.get_mut(&tag);
        let ready = match items {
            Some(items) => match items.ready.pop_front() {
                None if !items.closed => {
                    items.next = Some(deferred);
                    return Ok(item);
                }
                ready => ready,
            },
            None => None,
        };
        let more = ready.as_ref().is_some_and(|finished| finished.more);
        let ended = if more { None } else { waiting.streams.remove(&tag) };
        drop(waiting);
        resolve(deferred, move || {
            drop(ended);
            ready.map_or_else(
                || Completion::refused(HostError::Closed.into(), "uncertain"),
                |finished| Completion::new(&finished),
            )
        });
        Ok(item)
    }

    /// Let a stream give more items. It may have ended already.
    #[napi]
    pub fn stream_credit(&self, operation: BigInt, items: u32) {
        self.handle.0.credit(OperationId(number(&operation)), items).ok();
    }

    /// Start to read.
    ///
    /// # Errors
    ///
    /// Only if Node cannot make a promise.
    #[napi]
    pub fn read<'env>(
        &self,
        env: &'env Env,
        file: BigInt,
        offset: Option<BigInt>,
        size: u32,
    ) -> napi::Result<Started<'env>> {
        let len = usize::try_from(size).map_err(thrown)?;
        let offset = offset.as_ref().map(number);
        self.start(env, Ok(Operation::Read { file: FileId(number(&file)), offset, len }))
    }

    /// Start to write a copy of `data`.
    ///
    /// # Errors
    ///
    /// Only if Node cannot make a promise.
    #[napi]
    pub fn write<'env>(
        &self,
        env: &'env Env,
        file: BigInt,
        offset: Option<BigInt>,
        data: Uint8Array,
    ) -> napi::Result<Started<'env>> {
        let offset = offset.as_ref().map(number);
        let copied = host::copy(&data).map(|data| Operation::Write {
            file: FileId(number(&file)),
            offset,
            data,
        });
        self.start(env, copied.map_err(Into::into))
    }

    /// Start to read into parts of these sizes.
    ///
    /// # Errors
    ///
    /// Only if Node cannot make a promise.
    #[napi]
    pub fn read_vectored<'env>(
        &self,
        env: &'env Env,
        file: BigInt,
        offset: Option<BigInt>,
        sizes: Vec<u32>,
    ) -> napi::Result<Started<'env>> {
        let lens = sizes.into_iter().map(usize::try_from).collect::<Result<Vec<_>, _>>();
        let offset = offset.as_ref().map(number);
        let read = host::read_vectored(FileId(number(&file)), offset, &lens.map_err(thrown)?);
        self.start(env, read.map_err(Into::into))
    }

    /// Start to write a copy of the parts.
    ///
    /// # Errors
    ///
    /// Only if Node cannot make a promise.
    #[napi]
    pub fn write_vectored<'env>(
        &self,
        env: &'env Env,
        file: BigInt,
        offset: Option<BigInt>,
        parts: Vec<Uint8Array>,
    ) -> napi::Result<Started<'env>> {
        let offset = offset.as_ref().map(number);
        let parts = parts.iter().map(|part| &**part);
        let write = host::write_vectored(FileId(number(&file)), offset, parts);
        self.start(env, write.map_err(Into::into))
    }

    /// Start to copy between two files.
    ///
    /// # Errors
    ///
    /// Only if Node cannot make a promise.
    #[napi]
    pub fn copy_range<'env>(
        &self,
        env: &'env Env,
        from: BigInt,
        from_offset: Option<BigInt>,
        to: BigInt,
        to_offset: Option<BigInt>,
        size: u32,
    ) -> napi::Result<Started<'env>> {
        let copy = Operation::CopyRange {
            from: FileId(number(&from)),
            from_offset: from_offset.as_ref().map(number),
            to: FileId(number(&to)),
            to_offset: to_offset.as_ref().map(number),
            len: size,
        };
        self.start(env, Ok(copy))
    }

    /// Start to move bytes to or from a pipe.
    ///
    /// # Errors
    ///
    /// Only if Node cannot make a promise.
    #[napi]
    pub fn splice<'env>(
        &self,
        env: &'env Env,
        from: BigInt,
        from_offset: Option<BigInt>,
        to: BigInt,
        to_offset: Option<BigInt>,
        size: u32,
    ) -> napi::Result<Started<'env>> {
        let splice = Operation::Splice {
            from: FileId(number(&from)),
            from_offset: from_offset.as_ref().map(number),
            to: FileId(number(&to)),
            to_offset: to_offset.as_ref().map(number),
            len: size,
        };
        self.start(env, Ok(splice))
    }

    /// Start to move bytes from one file to another, by the way that the two allow.
    ///
    /// # Errors
    ///
    /// Only if Node cannot make a promise.
    #[napi]
    pub fn transfer<'env>(
        &self,
        env: &'env Env,
        from: BigInt,
        from_offset: Option<BigInt>,
        to: BigInt,
        to_offset: Option<BigInt>,
        size: u32,
    ) -> napi::Result<Started<'env>> {
        let transfer = Operation::Transfer {
            from: FileId(number(&from)),
            from_offset: from_offset.as_ref().map(number),
            to: FileId(number(&to)),
            to_offset: to_offset.as_ref().map(number),
            len: size,
        };
        self.start(env, Ok(transfer))
    }

    /// Start to copy from one pipe to another.
    ///
    /// # Errors
    ///
    /// Only if Node cannot make a promise.
    #[napi]
    pub fn tee<'env>(
        &self,
        env: &'env Env,
        from: BigInt,
        to: BigInt,
        size: u32,
    ) -> napi::Result<Started<'env>> {
        let (from, to) = (FileId(number(&from)), FileId(number(&to)));
        self.start(env, Ok(Operation::Tee { from, to, len: size }))
    }

    /// What divides offsets, what divides sizes, and the limit, or zeros.
    #[napi]
    pub fn direct_alignment(&self, file: BigInt) -> Either<Vec<BigInt>, Refusal> {
        match self.handle.0.alignment(FileId(number(&file))) {
            Ok(found) => Either::A(found.map(BigInt::from).to_vec()),
            Err(error) => Either::B(error.into()),
        }
    }

    /// Reserve address space. `kind` is a number of the C API.
    #[napi]
    pub fn reserve(&self, granule: BigInt, count: u32, kind: u32) -> Either<BigInt, Refusal> {
        let made = host::backing(kind).and_then(|kind| {
            let granule = usize::try_from(number(&granule)).map_err(|_| ErrorKind::InvalidInput)?;
            self.handle.0.reserve_memory(granule, count, kind)
        });
        match made {
            Ok(id) => Either::A(id.0.into()),
            Err(error) => Either::B(error.into()),
        }
    }

    /// The address of a socket or of its peer.
    #[napi]
    pub fn address(&self, socket: BigInt, peer: bool) -> Either<NativeAddress, Refusal> {
        let found = self.handle.0.socket_name(FileId(number(&socket)), peer);
        match found.and_then(|name| Address::try_from(&name)) {
            Ok(address) => Either::A(address.into()),
            Err(error) => Either::B(error.into()),
        }
    }

    /// Start a timer.
    ///
    /// # Errors
    ///
    /// Only if Node cannot make a promise.
    #[napi]
    pub fn sleep<'env>(&self, env: &'env Env, milliseconds: f64) -> napi::Result<Started<'env>> {
        // One that is too long for a `Duration` is as good as endless.
        let time = Duration::try_from_secs_f64(milliseconds / 1000.0).unwrap_or(Duration::MAX);
        self.start(env, Ok(Operation::Sleep(time)))
    }

    /// Create a server end of a named pipe of Windows.
    #[napi]
    pub fn pipe_server(
        &self,
        name: String,
        read: bool,
        write: bool,
        first: bool,
    ) -> Either<BigInt, Refusal> {
        match self.handle.0.pipe_server(&name, PipeServer { read, write, first }) {
            Ok(file) => Either::A(file.0.into()),
            Err(error) => Either::B(error.into()),
        }
    }

    /// Start to wait for a wake of a word.
    ///
    /// # Errors
    ///
    /// Only if Node cannot make a promise.
    #[napi]
    pub fn word_wait<'env>(
        &self,
        env: &'env Env,
        word: &NativeWord,
        expected: u32,
    ) -> napi::Result<Started<'env>> {
        self.start(env, Ok(Operation::WaitWord { word: word.0.clone(), expected }))
    }

    /// Start to wake waits for a word.
    ///
    /// # Errors
    ///
    /// Only if Node cannot make a promise.
    #[napi]
    pub fn word_wake<'env>(
        &self,
        env: &'env Env,
        word: &NativeWord,
        most: u32,
    ) -> napi::Result<Started<'env>> {
        self.start(env, Ok(Operation::WakeWord { word: word.0.clone(), most }))
    }

    /// Ask to stop an operation. It may have ended already.
    #[napi]
    pub fn cancel(&self, operation: BigInt) {
        self.handle.0.cancel(OperationId(number(&operation))).ok();
    }

    /// Ask to stop the operation with a tag. It may have ended already.
    #[napi]
    pub fn cancel_tag(&self, tag: BigInt) {
        self.handle.0.cancel_tag(number(&tag)).ok();
    }

    /// Bound the operation before it in a chain.
    ///
    /// # Errors
    ///
    /// Only if Node cannot make a promise.
    #[napi]
    pub fn deadline<'env>(&self, env: &'env Env, milliseconds: f64) -> napi::Result<Started<'env>> {
        let time = Duration::try_from_secs_f64(milliseconds / 1000.0).unwrap_or(Duration::MAX);
        self.start(env, Ok(Operation::Deadline(time)))
    }

    /// Collect the operations that start from now on, until `end_chain`.
    #[napi]
    pub fn begin_chain(&self) -> Option<Refusal> {
        self.handle.0.collect().err().map(Into::into)
    }

    /// Start what was collected as one chain, if it is this many operations. Otherwise, or if the
    /// engine refuses the chain, each of them ends with the refusal.
    #[napi]
    pub fn end_chain(&self, count: Option<u32>) {
        let steps = self.handle.0.collection();
        let tags: Vec<u64> = steps.iter().map(|&(_, tag)| tag).collect();
        let whole = count.is_some_and(|count| usize::try_from(count) == Ok(tags.len()));
        let started = match count {
            _ if whole => self.handle.0.submit_chain(steps).map(drop),
            Some(_) => Err(ErrorKind::InvalidInput.into()),
            None => Err(ErrorKind::Canceled.into()),
        };
        let Err(error) = started else { return };
        let refusal = Refusal::from(error);
        for tag in tags {
            let waiting = lock(&self.pending).operations.remove(&tag);
            if let Some((deferred, _)) = waiting {
                let refusal = Refusal { kind: refusal.kind.clone(), os_code: refusal.os_code };
                resolve(deferred, move || Completion::refused(refusal, "none"));
            }
        }
    }

    /// Start an operation on files or paths. The binding copies its arguments.
    ///
    /// # Errors
    ///
    /// Only if Node cannot make a promise.
    #[napi]
    pub fn file<'env>(
        &self,
        env: &'env Env,
        name: String,
        arguments: FileArguments,
    ) -> napi::Result<Started<'env>> {
        let long = |value: &Option<BigInt>| value.as_ref().map_or(0, number);
        let flags = arguments.flags.unwrap_or(0);
        // The text of an IP address, which JavaScript has no way to parse.
        let datagram = matches!(name.as_str(), "send_to" | "send_to_zero_copy" | "send_message");
        let addressed = datagram || matches!(name.as_str(), "bind" | "connect");
        let ip = if addressed && matches!(flags, IPV4 | IPV6) {
            arguments.path.as_deref().and_then(|text| text.parse::<IpAddr>().ok())
        } else {
            None
        };
        let octets: Option<Vec<u8>> = ip.map(|ip| match ip {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        });
        let text = arguments.second.as_deref().unwrap_or_default().as_bytes();
        let data = arguments.data.as_deref().unwrap_or_default();
        // The data of a datagram comes second, after its address.
        let (second, data) = match arguments.payload.as_deref() {
            Some(payload) => (payload, data),
            None if datagram => (data, &[][..]),
            None => (text, data),
        };
        let files: Vec<u64> = arguments.files.iter().flatten().map(number).collect();
        let request = FileRequest {
            files: &files,
            environment: arguments.environment.as_deref().unwrap_or_default(),
            file: long(&arguments.file),
            directory: long(&arguments.directory),
            // The address is in `data` by now, and this is the source.
            path: if name == "send_message" {
                text
            } else {
                arguments.path.as_deref().unwrap_or_default().as_bytes()
            },
            second,
            offset: long(&arguments.offset),
            len: long(&arguments.size),
            flags,
            data: octets.as_deref().unwrap_or(data),
        };
        #[expect(unsafe_code, reason = "JavaScript has no word for a method that needs a promise")]
        let operation = if name.starts_with("unsafe_") {
            // SAFETY: the method of JavaScript is named so too, and its caller vouches for the
            // command.
            unsafe { request.vouched(&name) }
        } else {
            request.operation(&name)
        };
        self.start(env, operation)
    }

    /// Start the function of the C API with this name without `charon_`. It copies its arguments.
    ///
    /// # Errors
    ///
    /// Only if Node cannot make a promise.
    #[napi]
    pub fn compute<'env>(
        &self,
        env: &'env Env,
        name: String,
        algorithm: u32,
        arguments: ComputeArguments,
    ) -> napi::Result<Started<'env>> {
        let input = Input {
            algorithm,
            der: arguments.der.unwrap_or(false),
            number: arguments.number.as_ref().map_or(0, number),
            data: arguments.data.as_deref().unwrap_or_default(),
            key: arguments.key.as_deref().unwrap_or_default(),
            nonce: arguments.nonce.as_deref().unwrap_or_default(),
            associated: arguments.associated.as_deref().unwrap_or_default(),
            info: arguments.info.as_deref().unwrap_or_default(),
            signature: arguments.signature.as_deref().unwrap_or_default(),
        };
        self.start(env, Compute::named(&name).and_then(|compute| input.operation(compute)))
    }

    /// Close a file on a thread of Node's pool.
    #[napi(ts_return_type = "Promise<bigint | Refusal>")]
    pub fn close_file(&self, file: BigInt) -> AsyncTask<Work> {
        AsyncTask::new(Work::Close(Arc::clone(&self.handle), FileId(number(&file))))
    }

    /// Send the signal with this number of the C API to a child, or forget the child for 0, on a
    /// thread of Node's pool: it may wait for the end of a canceled wait.
    #[napi(ts_return_type = "Promise<bigint | Refusal>")]
    pub fn signal_child(&self, child: BigInt, signal: u32) -> AsyncTask<Work> {
        AsyncTask::new(Work::Signal(Arc::clone(&self.handle), ChildId(number(&child)), signal))
    }

    /// Cancel what runs, and wait for that on a thread of Node's pool.
    #[napi(ts_return_type = "Promise<bigint | Refusal>")]
    pub fn close(&self) -> AsyncTask<Work> {
        AsyncTask::new(Work::End(Arc::clone(&self.handle), Arc::clone(&self.delivery)))
    }
}

/// A number of 32 bits that operations wait on.
#[napi]
pub struct NativeWord(FutexWord);

#[napi]
impl NativeWord {
    /// Create a word with this value.
    #[napi(constructor)]
    #[must_use]
    pub fn new(value: u32) -> Self {
        Self(FutexWord::new(value))
    }

    /// The value.
    #[napi]
    #[must_use]
    pub fn load(&self) -> u32 {
        self.0.load(Ordering::Acquire)
    }

    /// Change the value.
    #[napi]
    pub fn store(&self, value: u32) {
        self.0.store(value, Ordering::Release);
    }

    /// Add in one step, and give what the value was before.
    #[napi]
    #[must_use]
    pub fn add(&self, number: u32) -> u32 {
        self.0.fetch_add(number, Ordering::AcqRel)
    }
}

/// What may wait for the system, and so must not run on the event loop.
pub enum Work {
    /// Close a file.
    Close(Arc<Handle>, FileId),
    /// Send a signal to a child, or forget it.
    Signal(Arc<Handle>, ChildId, u32),
    /// End the engine.
    End(Arc<Handle>, Delivery),
}

impl Task for Work {
    type Output = Result<u64, HostError>;
    type JsValue = Either<BigInt, Refusal>;

    fn compute(&mut self) -> napi::Result<Self::Output> {
        Ok(match self {
            Self::Close(handle, file) => handle.0.detach(*file).map(|()| 0),
            Self::Signal(handle, child, 0) => handle.0.release(*child).map(|()| 0),
            Self::Signal(handle, child, signal) => {
                host::child_signal(*signal).and_then(|by| handle.0.signal(*child, by)).map(|()| 0)
            }
            Self::End(handle, delivery) => {
                handle.0.shutdown();
                join(delivery);
                Ok(0)
            }
        })
    }

    fn resolve(&mut self, _env: Env, output: Self::Output) -> napi::Result<Self::JsValue> {
        Ok(match output {
            Ok(file) => Either::A(file.into()),
            Err(error) => Either::B(error.into()),
        })
    }
}
