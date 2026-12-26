//! An engine on a thread of its own.
//!
//! [`Engine::scope`] keeps an engine on the thread that made it. Runtimes such as a Python
//! event loop, goroutines or the Node event loop cannot live inside such a call, so [`Host`]
//! runs one on its own thread. Each call sends that thread a message.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::time::Duration;
use std::fs::File;
use std::path::Path;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Instant;

use crate::fallible::{self, NO_MEMORY};
use charon::buf::{Heap, IoBuf};
use charon::cookie::CompletionCookie;
use charon::direct::DirectAlign;
use charon::engine::{Activity, Config, Engine, Remote};
use charon::error::{Error, ErrorKind};
use charon::net::{ReceivedMessage, SocketName};
use charon::offload::{OffloadPlaces, OffloadTicket};
use charon::op::{
    Done, FailureEffect, Metadata, OwnedDescriptor, Signal, SignalInfo, SignalSet, SyscallOp,
    SyscallOpKind, TerminalOutcome, Ticket,
};
use charon::path::AddrBuf;
use charon::process::{ChildHandle, ExitStatus, FutexWord, PipeSetup, ProcessControlBlock};
use charon::resource::Resource;
use charon::state::{Canceling, Completed, Running, Unsubmitted};

mod algorithms;
mod chains;
mod compute;
mod devices;
mod files;
mod memory;
mod pipes;
mod processes;
mod raw;
pub(crate) mod request;
mod settings;
mod sockets;
mod streams;
mod transfer;

pub use crate::ffi::{Address, backing, charon_signal as SignalRecord, child_signal, signal_set};
use chains::Collected;
pub use chains::Step;
pub use compute::{Compute, ComputeOperation, Input, Secret};
pub use devices::DeviceOperation;
pub use files::{AttributeOwner, FileOperation, PathAt};
pub use memory::{Backing, Granule, Granules, MAX_RESERVATIONS, MemoryOperation, ReservationId};
use memory::{Buffers, Regions, Registered};
pub use pipes::PipeServer;
pub use processes::{ChildId, ProcessOperation, command};
pub use raw::{RawArgument, RawOperation, RawPayload};
pub use request::{FileRequest, file_kind_name};
pub use settings::{Settings, backends, quirks};
pub use sockets::{SendDetails, SocketOperation};
use streams::Streams;
pub use transfer::{MAX_PARTS, copy, read_vectored, write_vectored};

/// What the engines of this process share. Two copies of this library have two of them,
/// which charon does not support.
#[cfg(not(feature = "rayon"))]
static PCB: ProcessControlBlock = ProcessControlBlock::new();
/// A closure goes to rayon only if its caller names that place.
#[cfg(feature = "rayon")]
static PCB: ProcessControlBlock = ProcessControlBlock::new().with_rayon_offload();

/// Keep `signals` for the engines that this thread starts from now on. Call it before the process
/// has any other thread.
///
/// # Errors
///
/// As for [`ProcessControlBlock::block_signals`].
pub fn block_signals(signals: SignalSet) -> Result<(), HostError> {
    PCB.block_signals(signals).map_err(HostError::Engine)
}

/// The most operations and files of one host.
pub const MAX_CAPACITY: u32 = 1 << 16;

/// Requests that wait for the engine thread before a caller has to wait to send one.
const QUEUED: usize = 64;

/// Why a host did not do what was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostError {
    /// The engine refused it, or stopped with this error.
    Engine(Error),
    /// The host is shut down, and every completion was taken.
    Closed,
}

impl From<Error> for HostError {
    fn from(error: Error) -> Self {
        Self::Engine(error)
    }
}

impl From<ErrorKind> for HostError {
    fn from(kind: ErrorKind) -> Self {
        Self::Engine(Error::new(kind))
    }
}

/// A file registered with one host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileId(pub u64);

/// One accepted operation of one host. It is never 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OperationId(pub u64);

/// What to run.
pub enum Operation {
    /// Read up to `len` bytes, from `offset` or from the file's own position.
    Read {
        /// The file.
        file: FileId,
        /// Where, or `None` for the file's own position, which Windows refuses for a file
        /// that has offsets.
        offset: Option<u64>,
        /// The most bytes to read.
        len: usize,
    },
    /// Write `data`, at `offset` or at the file's own position.
    Write {
        /// The file.
        file: FileId,
        /// Where, or `None` for the file's own position, which Windows refuses for a file
        /// that has offsets.
        offset: Option<u64>,
        /// The bytes.
        data: IoBuf<Heap, Unsubmitted>,
    },
    /// Read into several parts, filled from first to last. [`read_vectored`] makes it.
    ReadVectored {
        /// The file.
        file: FileId,
        /// Where, as for `Read`.
        offset: Option<u64>,
        /// The most bytes of each part.
        lens: Vec<usize>,
    },
    /// Write several parts, from first to last. [`write_vectored`] makes it.
    WriteVectored {
        /// The file.
        file: FileId,
        /// Where, as for `Write`.
        offset: Option<u64>,
        /// The parts.
        data: Vec<IoBuf<Heap, Unsubmitted>>,
    },
    /// Copy up to `len` bytes between two files inside the system.
    CopyRange {
        /// The file to read.
        from: FileId,
        /// Where, or `None` for the file's own position.
        from_offset: Option<u64>,
        /// The file to write.
        to: FileId,
        /// Where, or `None` for the file's own position.
        to_offset: Option<u64>,
        /// The most bytes to copy.
        len: u32,
    },
    /// Move up to `len` bytes inside the system. One of the two is a pipe.
    Splice {
        /// The file to read.
        from: FileId,
        /// Where, or `None` for the file's own position and for a pipe.
        from_offset: Option<u64>,
        /// The file to write.
        to: FileId,
        /// Where, or `None` for the file's own position and for a pipe.
        to_offset: Option<u64>,
        /// The most bytes to move.
        len: u32,
    },
    /// Move up to `len` bytes between files, pipes, stream sockets and devices. Only files get an
    /// offset.
    Transfer {
        /// The file to read.
        from: FileId,
        /// Where, or `None` for the file's own position and for a pipe.
        from_offset: Option<u64>,
        /// The file to write.
        to: FileId,
        /// Where, or `None` for the file's own position and for a pipe.
        to_offset: Option<u64>,
        /// The most bytes to move.
        len: u32,
    },
    /// Copy up to `len` bytes from one pipe to another, and leave them in the first.
    Tee {
        /// The pipe to read.
        from: FileId,
        /// The pipe to write.
        to: FileId,
        /// The most bytes to copy.
        len: u32,
    },
    /// Create a pipe. The completion has both ends.
    Pipe,
    /// Work with files and paths.
    File(FileOperation),
    /// Work with sockets.
    Socket(SocketOperation),
    /// Work with child processes.
    Process(ProcessOperation),
    /// Work with reserved address space.
    Memory(MemoryOperation),
    /// Work with devices.
    Device(DeviceOperation),
    /// Run a command by its number.
    Raw(RawOperation),
    /// Compute.
    Compute(Box<ComputeOperation>),
    /// Wait for a wake of `word`, which fails with `WouldBlock` if it is not `expected`.
    WaitWord {
        /// The word.
        word: FutexWord,
        /// What it must be for the wait to begin.
        expected: u32,
    },
    /// Wake waiters of `word`. The output is a [`Value`](Output::Value) with their number.
    WakeWord {
        /// The word.
        word: FutexWord,
        /// The most waiters to wake.
        most: u32,
    },
    /// Finish after this time.
    Sleep(Duration),
    /// Cancel the operation before it in a chain of two, unless that ends within this time.
    Deadline(Duration),
    /// Run a closure on another thread, in one of these places.
    Offload(OffloadPlaces, Box<dyn FnOnce() -> u64 + Send>),
}

impl Operation {
    /// Open the directories that Windows paths start from.
    #[cfg(windows)]
    fn anchor(&mut self) -> Result<(), HostError> {
        if let Self::File(operation) = self {
            operation.anchor()?;
        }
        Ok(())
    }

    /// Run `closure` in one of `places`.
    ///
    /// # Errors
    ///
    /// `OutOfMemory`. The closure is then dropped.
    pub fn offload(
        places: OffloadPlaces,
        closure: impl FnOnce() -> u64 + Send + 'static,
    ) -> Result<Self, Error> {
        Ok(Self::Offload(places, Box::write(fallible::room()?, closure)))
    }
}

impl core::fmt::Debug for Operation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Read { .. } => "Read",
            Self::Write { .. } => "Write",
            Self::ReadVectored { .. } => "ReadVectored",
            Self::WriteVectored { .. } => "WriteVectored",
            Self::CopyRange { .. } => "CopyRange",
            Self::Splice { .. } => "Splice",
            Self::Transfer { .. } => "Transfer",
            Self::Tee { .. } => "Tee",
            Self::Pipe => "Pipe",
            Self::File(operation) => return operation.fmt(f),
            Self::Socket(operation) => return operation.fmt(f),
            Self::Process(operation) => return operation.fmt(f),
            Self::Memory(operation) => return operation.fmt(f),
            Self::Device(operation) => return operation.fmt(f),
            Self::Compute(_) => "Compute",
            Self::WaitWord { .. } => "WaitWord",
            Self::WakeWord { .. } => "WakeWord",
            Self::Sleep(_) => "Sleep",
            Self::Deadline(_) => "LinkTimeout",
            Self::Offload(..) => "Offload",
            Self::Raw(_) => "Raw",
        })
    }
}

/// How one operation ended, or what a stream gave so far.
#[derive(Debug)]
pub struct Finished {
    /// The operation.
    pub id: OperationId,
    /// What the caller passed to [`Host::submit`].
    pub tag: u64,
    /// How it ended, and what it did.
    pub outcome: TerminalOutcome,
    /// What it gave.
    pub output: Output,
    /// The operation is a stream that goes on. Its last completion has no output.
    pub more: bool,
}

/// What an operation gives besides its outcome.
#[derive(Debug)]
pub enum Output {
    /// Nothing.
    None,
    /// The bytes that were read.
    Bytes(IoBuf<Heap, Completed>),
    /// Bytes that are wiped when they are dropped.
    Secret(Secret),
    /// A digest.
    Digest(charon::crypto::Digest),
    /// Bytes or a datagram that a stream received.
    Item(IoBuf<Heap, Unsubmitted>),
    /// The parts of a vectored read. Those that it did not reach are empty.
    Parts(Vec<IoBuf<Heap, Completed>>),
    /// The result of an offloaded closure that returned.
    Value(u64),
    /// A file that was opened, which the host now owns.
    File(FileId),
    /// The end of a new pipe to read, and the one to write, which the host now owns.
    Pipe(FileId, FileId),
    /// The files of a message, which the host now owns.
    Files {
        /// The byte that came with them, or `None` at the end of the connection.
        marker: Option<u8>,
        /// The files, in the order in which they were sent.
        files: Vec<FileId>,
    },
    /// The metadata of a file.
    Metadata(Metadata),
    /// A datagram.
    Datagram {
        /// Its bytes.
        bytes: IoBuf<Heap, Completed>,
        /// Who sent it, whether there was no room for the rest of it, and its details.
        message: ReceivedMessage,
    },
    /// The addresses of a host.
    Addresses(AddrBuf),
    /// A child process that started, which the host now holds, and its number in the system.
    Child(ChildId, u32),
    /// How a child process ended.
    Exit(ExitStatus),
    /// A signal that came.
    Signal(SignalInfo),
}

/// What [`Output::datagram`] gives.
pub type DatagramDetails = ([u64; 8], Option<Address<Vec<u8>>>);

impl Output {
    /// The bytes that were read, or none.
    #[must_use]
    pub fn bytes(&self) -> Option<&[u8]> {
        if let Self::Bytes(bytes) | Self::Datagram { bytes, .. } = self {
            Some(bytes.as_slice())
        } else if let Self::Item(bytes) = self {
            Some(bytes.as_slice())
        } else if let Self::Secret(secret) = self {
            Some(secret.bytes())
        } else if let Self::Digest(digest) = self {
            Some(digest.as_bytes())
        } else {
            None
        }
    }

    /// The addresses of a host, or the sender of a datagram.
    #[must_use]
    pub fn addresses(&self) -> &[SocketAddr] {
        if let Self::Addresses(found) = self {
            found.addresses()
        } else if let Self::Datagram { message, .. } = self {
            message.source.as_slice()
        } else {
            &[]
        }
    }

    /// [`Output::addresses`] in the numbers of the C API.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::OutOfMemory`].
    pub fn raw_addresses(&self) -> Result<Vec<Address<Vec<u8>>>, HostError> {
        let found = self.addresses();
        let mut raw = fallible::list(found.len())?;
        for address in found {
            raw.push(Address::try_from(&SocketName::Ip(*address))?);
        }
        Ok(raw)
    }

    /// The numbers of the C record `charon_datagram` in their order, and the destination if it is
    /// known.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::OutOfMemory`].
    pub fn datagram(&self) -> Result<Option<DatagramDetails>, HostError> {
        let Self::Datagram { message, .. } = self else { return Ok(None) };
        let found = crate::ffi::charon_datagram::from(message);
        let numbers = [
            found.timestamp,
            found.known.into(),
            found.hop_limit.into(),
            found.traffic_class.into(),
            found.segment_size.into(),
            found.network_interface.into(),
            found.transmit_id.into(),
            found.transmit_stage.into(),
        ];
        let there = found.known & crate::ffi::CHARON_DATAGRAM_DESTINATION != 0;
        let destination = there
            .then(|| Address::try_from(&SocketName::try_from(&found.destination)?))
            .transpose()?;
        Ok(Some((numbers, destination)))
    }

    /// The files of a message, or none.
    #[must_use]
    pub fn received(&self) -> &[FileId] {
        if let Self::Files { files, .. } = self { files } else { &[] }
    }

    /// The file that was opened, or both ends of a pipe: the one to read first.
    #[must_use]
    pub const fn files(&self) -> (Option<FileId>, Option<FileId>) {
        match self {
            Self::File(file) => (Some(*file), None),
            Self::Pipe(reader, writer) => (Some(*reader), Some(*writer)),
            Self::None
            | Self::Bytes(_)
            | Self::Item(_)
            | Self::Parts(_)
            | Self::Value(_)
            | Self::Files { .. }
            | Self::Metadata(_)
            | Self::Datagram { .. }
            | Self::Addresses(_)
            | Self::Child(..)
            | Self::Exit(_)
            | Self::Secret(_)
            | Self::Digest(_)
            | Self::Signal(_) => (None, None),
        }
    }

    /// The parts of a vectored read, or none.
    #[must_use]
    pub fn parts(&self) -> &[IoBuf<Heap, Completed>] {
        if let Self::Parts(parts) = self { parts } else { &[] }
    }

    /// The two numbers of the C API for a child that started or ended.
    #[must_use]
    pub fn child(&self) -> Option<(u64, u64)> {
        match self {
            Self::Child(child, pid) => Some((child.0, (*pid).into())),
            Self::Exit(status) => Some(crate::ffi::ended(*status)),
            Self::None
            | Self::Bytes(_)
            | Self::Item(_)
            | Self::Parts(_)
            | Self::Value(_)
            | Self::File(_)
            | Self::Pipe(..)
            | Self::Files { .. }
            | Self::Metadata(_)
            | Self::Datagram { .. }
            | Self::Addresses(_)
            | Self::Secret(_)
            | Self::Digest(_)
            | Self::Signal(_) => None,
        }
    }

    /// The signal that came, as in the C API.
    #[must_use]
    pub fn signal(&self) -> Option<SignalRecord> {
        if let Self::Signal(info) = self { Some(info.into()) } else { None }
    }

    /// The number that an offloaded closure returned.
    #[must_use]
    pub const fn value(&self) -> Option<u64> {
        if let Self::Value(value) = self { Some(*value) } else { None }
    }
}

enum Request {
    Submit(Operation, u64, SyncSender<Result<OperationId, Error>>),
    /// Run a closure without a completion.
    Run(OffloadPlaces, Box<dyn FnOnce() -> u64 + Send>, SyncSender<Result<(), Error>>),
    /// Start operations one after another.
    Chain(Vec<Step>, SyncSender<Result<Vec<OperationId>, Error>>),
    Cancel(OperationId, SyncSender<Result<(), Error>>),
    /// Cancel every operation with this tag.
    CancelTag(u64, SyncSender<Result<(), Error>>),
    /// Take a place for a file, before anything is opened.
    Reserve(SyncSender<Result<FileId, Error>>),
    /// Fill the place, or give it back.
    Attach(FileId, Option<File>, SyncSender<Result<(), Error>>),
    Detach(FileId, SyncSender<Result<(), Error>>),
    /// Send a signal to a child process, or end it.
    Signal(ChildId, Option<Signal>, SyncSender<Result<(), Error>>),
    Release(ChildId, SyncSender<Result<(), Error>>),
    Reservation(usize, u32, Backing, SyncSender<Result<ReservationId, Error>>),
    Name(FileId, bool, SyncSender<Result<SocketName, Error>>),
    Align(FileId, SyncSender<Result<Option<DirectAlign>, Error>>),
    /// Let a stream give more items.
    Credit(OperationId, u32, SyncSender<Result<(), Error>>),
    Shutdown,
}

#[derive(Debug)]
struct Queue {
    finished: VecDeque<Finished>,
    /// Accepted operations whose completion nobody has taken.
    untaken: usize,
    /// Items of streams in `finished`, which has room for them besides the completions of what is
    /// accepted.
    items: usize,
    /// The engine is gone, with the error that stopped it, if one did.
    closed: bool,
    failure: Option<Error>,
}

impl Queue {
    /// Room for `count` more items or accepted operations, so that no completion needs memory.
    fn make_room(&mut self, count: usize) -> Result<(), Error> {
        let needed = self.items.saturating_add(self.untaken).saturating_add(count);
        let more = needed.saturating_sub(self.finished.len());
        self.finished.try_reserve(more).map_err(|_| NO_MEMORY)
    }

    fn pop(&mut self) -> Option<Finished> {
        let finished = self.finished.pop_front()?;
        let taken = if finished.more { &mut self.items } else { &mut self.untaken };
        *taken = taken.saturating_sub(1);
        Some(finished)
    }
}

#[derive(Debug)]
struct Shared {
    queue: Mutex<Queue>,
    ready: Condvar,
    capacity: usize,
}

impl Shared {
    /// No code panics while it holds the lock, so the queue is whole even if it is poisoned.
    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Reports the end of the engine thread, also when it panics.
struct Gone(Arc<Shared>);

impl Drop for Gone {
    fn drop(&mut self) {
        self.0.queue().closed = true;
        self.0.ready.notify_all();
    }
}

type Started = Result<(Remote, [bool; SyscallOpKind::COUNT]), Error>;

/// The engine thread: run an engine until it is told to stop.
fn own(config: &Config, shared: &Shared, inbox: &Receiver<Request>, started: &SyncSender<Started>) {
    let regions = Regions::default();
    let ran = Engine::<Buffers<'_>>::scope(&PCB, config, |engine| {
        let supported = SyscallOpKind::ALL.map(|kind| engine.supports(kind));
        let remote = engine.remote();
        // A failed answer means that `Host::start` is gone.
        match Owner::new(engine, &regions, shared, inbox) {
            Ok(owner) if started.send(Ok((remote, supported))).is_ok() => owner.run(),
            Ok(_) => {}
            Err(error) => drop(started.send(Err(error))),
        }
    });
    if let Err(error) = ran {
        started.send(Err(error)).ok();
    }
}

/// An engine on its own thread. Any thread may call it.
///
/// Dropping it cancels what runs, waits for that to end, and discards the completions.
/// A closure that never returns therefore blocks the drop.
#[derive(Debug)]
pub struct Host {
    collected: Collected,
    requests: SyncSender<Request>,
    remote: Remote,
    shared: Arc<Shared>,
    supported: [bool; SyscallOpKind::COUNT],
    thread: Option<JoinHandle<()>>,
}

impl Host {
    /// Start an engine.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for a capacity of 0 or above [`MAX_CAPACITY`], the errors of
    /// [`Engine::scope`], or the error if no thread could start.
    pub fn start(config: &Config) -> Result<Self, HostError> {
        let slots = config.capacity;
        if slots == 0 || slots > MAX_CAPACITY {
            return Err(ErrorKind::InvalidInput.into());
        }
        let capacity = usize::try_from(slots).map_err(|_| ErrorKind::InvalidInput)?;
        let shared = Arc::new(Shared {
            queue: Mutex::new(Queue {
                finished: fallible::deque(capacity)?,
                untaken: 0,
                items: 0,
                closed: false,
                failure: None,
            }),
            ready: Condvar::new(),
            capacity,
        });
        let (requests, inbox) = sync_channel(QUEUED);
        let (started, start) = sync_channel(1);
        let gone = Gone(Arc::clone(&shared));
        let reservations = u32::try_from(MAX_RESERVATIONS).map_err(|_| ErrorKind::InvalidInput)?;
        let config = config.clone().with_registered_files(slots);
        let config = config.with_registered_reservations(reservations);
        let run = move || own(&config, &gone.0, &inbox, &started);
        #[expect(
            clippy::disallowed_methods,
            reason = "the thread outlives this call; `Drop` joins it"
        )]
        let thread = std::thread::Builder::new()
            .name("charon-engine".into())
            .spawn(run)
            .map_err(Error::from)?;
        let (remote, supported) = start.recv().map_err(|_| HostError::Closed)??;
        Ok(Self {
            collected: Mutex::default(),
            requests,
            remote,
            shared,
            supported,
            thread: Some(thread),
        })
    }

    /// Whether this engine runs operations of this kind.
    #[must_use]
    pub fn supports(&self, kind: SyscallOpKind) -> bool {
        SyscallOpKind::ALL.iter().zip(&self.supported).any(|(&one, &yes)| one == kind && yes)
    }

    fn ask<T>(
        &self,
        request: impl FnOnce(SyncSender<Result<T, Error>>) -> Request,
    ) -> Result<T, HostError> {
        let (reply, answer) = sync_channel(1);
        self.requests.send(request(reply)).map_err(|_| HostError::Closed)?;
        self.remote.wake();
        Ok(answer.recv().map_err(|_| HostError::Closed)??)
    }

    /// Open a file and register it. The calling thread waits for the system to open it.
    ///
    /// # Errors
    ///
    /// The system's error, or that of [`attach`](Self::attach). A host that is full or shut
    /// down refuses before the system does anything, so it creates and empties no file.
    pub fn open(
        &self,
        path: &Path,
        options: &mut std::fs::OpenOptions,
    ) -> Result<FileId, HostError> {
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            /// `FILE_FLAG_OVERLAPPED` in `winbase.h`.
            const OVERLAPPED: u32 = 0x4000_0000;
            /// `FILE_FLAG_BACKUP_SEMANTICS` there: open directories too.
            const BACKUP: u32 = 0x0200_0000;
            options.custom_flags(OVERLAPPED | BACKUP);
        }
        let place = self.ask(Request::Reserve)?;
        match options.open(path) {
            Ok(file) => self.fill(place, Some(file)).map(|()| place),
            Err(error) => {
                // It fails only if the engine is gone, and the place with it.
                self.fill(place, None).ok();
                Err(HostError::Engine(error.into()))
            }
        }
    }

    /// Register an open file, which the engine then owns. On Windows it must be open for
    /// overlapped I/O.
    ///
    /// # Errors
    ///
    /// `Busy` if every place is taken, or the error of [`Engine::register`]. The file is
    /// then closed.
    pub fn attach(&self, file: File) -> Result<FileId, HostError> {
        let place = self.ask(Request::Reserve)?;
        self.fill(place, Some(file)).map(|()| place)
    }

    fn fill(&self, place: FileId, file: Option<File>) -> Result<(), HostError> {
        self.ask(|reply| Request::Attach(place, file, reply))
    }

    /// Close a file.
    ///
    /// # Errors
    ///
    /// `Busy` while an operation uses it, and `BadDescriptor` for one already closed.
    pub fn detach(&self, file: FileId) -> Result<(), HostError> {
        self.ask(|reply| Request::Detach(file, reply))
    }

    /// Send `signal` to a child process, or end it at once without one. It must still be waited
    /// for.
    ///
    /// # Errors
    ///
    /// `Busy` while a wait holds the child: cancel the wait first, after which this waits for the
    /// end of the wait. `BadDescriptor` for a child
    /// that was reaped or released, `Unsupported` for a signal on Windows, illumos and Solaris,
    /// and the system's error.
    pub fn signal(&self, child: ChildId, signal: Option<Signal>) -> Result<(), HostError> {
        self.ask(|reply| Request::Signal(child, signal, reply))
    }

    /// Forget a child process, which runs on. On Unix it stays a zombie once it ends, until this
    /// process ends.
    ///
    /// # Errors
    ///
    /// As for [`signal`](Self::signal).
    pub fn release(&self, child: ChildId) -> Result<(), HostError> {
        self.ask(|reply| Request::Release(child, reply))
    }

    /// The address of a socket, or that of its peer.
    ///
    /// # Errors
    ///
    /// `BadDescriptor` for a socket that is not open, `NotConnected` for one without a peer, and
    /// what the system refuses.
    pub fn socket_name(&self, socket: FileId, peer: bool) -> Result<SocketName, HostError> {
        self.ask(|reply| Request::Name(socket, peer, reply))
    }

    /// The multiple for offsets, that for lengths, and the most bytes of one operation of direct
    /// I/O on a file. A limit of 0 is none. All are 0 if the file was not opened for direct I/O.
    ///
    /// # Errors
    ///
    /// `BadDescriptor` for a file that is not open.
    pub fn alignment(&self, file: FileId) -> Result<[u64; 3], HostError> {
        let Some(align) = self.direct_align(file)? else { return Ok([0; 3]) };
        let mut len = align.len_align().get();
        let mut most = align.max_io_bytes().map_or(0, NonZeroUsize::get);
        if cfg!(windows) {
            // The file does not tell the stricter rules for vectored operations.
            let limit = transfer::PAGE * transfer::WINDOWS_PAGES;
            len = len.max(transfer::PAGE);
            most = if most == 0 { limit } else { most.min(limit) };
        }
        let numbers = [align.offset_align().get(), len, most];
        Ok(numbers.map(|number| u64::try_from(number).unwrap_or(u64::MAX)))
    }

    /// What direct I/O on a file needs, or `None` if it was not opened for that.
    ///
    /// # Errors
    ///
    /// `BadDescriptor` for a file that is not open.
    fn direct_align(&self, file: FileId) -> Result<Option<DirectAlign>, HostError> {
        self.ask(|reply| Request::Align(file, reply))
    }

    /// Start an operation. An error means that it did not start and has no completion.
    ///
    /// The completion carries `tag`. Another thread may take it before this call returns the
    /// id, so a caller that must find its own state then uses the tag.
    ///
    /// # Errors
    ///
    /// `Busy` if as many operations as the capacity run or wait to be taken, or the
    /// engine's refusal.
    pub fn submit(&self, operation: Operation, tag: u64) -> Result<OperationId, HostError> {
        #[cfg(windows)]
        let mut operation = operation;
        #[cfg(windows)]
        operation.anchor()?;
        // The caller makes a chain: `Self::collect`.
        let Some(operation) = self.keep(operation, tag)? else { return Ok(OperationId(0)) };
        self.ask(|reply| Request::Submit(operation, tag, reply))
    }

    /// Run `closure` in one of `places`. It has no completion: it tells its end itself, and is
    /// dropped without a run if the host shuts down first.
    ///
    /// # Errors
    ///
    /// That of [`Engine::offload`]. The closure is then dropped.
    pub fn run(
        &self,
        places: OffloadPlaces,
        closure: impl FnOnce() -> u64 + Send + 'static,
    ) -> Result<(), HostError> {
        let closure = Box::write(fallible::room()?, closure);
        self.ask(|reply| Request::Run(places, closure, reply))
    }

    /// Reserve address space for `count` granules of `granule` bytes, which is a power of two and at
    /// least a page of the system. Nothing is behind them yet. It stays until the host is dropped.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for other sizes or no granules, `Busy` for more than [`MAX_RESERVATIONS`], and
    /// the system's error.
    pub fn reserve_memory(
        &self,
        granule: usize,
        count: u32,
        backing: Backing,
    ) -> Result<ReservationId, HostError> {
        self.ask(|reply| Request::Reservation(granule, count, backing, reply))
    }

    /// Ask the engine to stop an operation. Its completion still arrives and tells what
    /// happened. Asking again changes nothing.
    ///
    /// # Errors
    ///
    /// `NotFound` once the operation has ended.
    pub fn cancel(&self, operation: OperationId) -> Result<(), HostError> {
        self.ask(|reply| Request::Cancel(operation, reply))
    }

    /// Let a stream give `items` more items.
    ///
    /// # Errors
    ///
    /// `NotFound` for a stream that has ended.
    pub fn credit(&self, stream: OperationId, items: u32) -> Result<(), HostError> {
        self.ask(|reply| Request::Credit(stream, items, reply))
    }

    /// Take the next completion, waiting up to `limit`, or without end for `None`.
    /// Several threads may wait; each completion goes to one of them.
    ///
    /// # Errors
    ///
    /// `TimedOut` after `limit`, [`HostError::Closed`] after a shutdown once every
    /// completion was taken, and the engine's error if one stopped it.
    pub fn wait(&self, limit: Option<Duration>) -> Result<Finished, HostError> {
        let deadline = limit.and_then(|limit| Instant::now().checked_add(limit));
        let mut queue = self.shared.queue();
        loop {
            if let Some(finished) = queue.pop() {
                return Ok(finished);
            }
            if queue.closed {
                return Err(queue.failure.take().map_or(HostError::Closed, HostError::Engine));
            }
            let Some(deadline) = deadline else {
                queue = self.shared.ready.wait(queue).unwrap_or_else(PoisonError::into_inner);
                continue;
            };
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(ErrorKind::TimedOut.into());
            }
            let waited = self.shared.ready.wait_timeout(queue, left);
            queue = waited.unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    /// Accept nothing more and cancel what runs. [`wait`](Self::wait) still gives every
    /// completion, then [`HostError::Closed`]. Calling it again changes nothing.
    pub fn shutdown(&self) {
        // A failure means that the engine is gone already.
        if self.requests.send(Request::Shutdown).is_ok() {
            self.remote.wake();
        }
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(thread) = self.thread.take() {
            // A panic there has closed the queue, which is all that is left to report.
            thread.join().ok();
        }
    }
}

enum Pending<'env> {
    Running(Ticket<'env, Running>),
    Offload(OffloadTicket<'env, u64>),
    Canceling(Ticket<'env, Canceling>, Option<charon::offload::OffloadOutput<u64>>),
}

impl Pending<'_> {
    const fn cookie(&self) -> CompletionCookie {
        match self {
            Self::Running(ticket) => ticket.cookie(),
            Self::Offload(offload) => offload.ticket.cookie(),
            Self::Canceling(ticket, _) => ticket.cookie(),
        }
    }
}

/// What the host keeps of an operation until its completion.
struct Entry<'env> {
    tag: u64,
    pending: Pending<'env>,
    /// Reserved for the file that the operation opens.
    place: Option<FileId>,
    /// Reserved for the end of a pipe to write.
    writer: Option<FileId>,
    /// Room for the parts of a vectored read.
    parts: Vec<IoBuf<Heap, Completed>>,
    /// Reserved for the files that a message brings.
    files: Vec<FileId>,
    /// The memory whose address the operation has.
    lent: Option<raw::Lent>,
    /// It has no completion for the caller.
    quiet: bool,
}

impl<'env> Entry<'env> {
    const fn new(tag: u64, pending: Pending<'env>, place: Option<FileId>) -> Self {
        Self {
            tag,
            pending,
            place,
            writer: None,
            parts: Vec::new(),
            files: Vec::new(),
            lent: None,
            quiet: false,
        }
    }
}

/// A place for a file. The generation keeps an old id from naming a later file.
struct Place<'env> {
    generation: u32,
    state: PlaceState<'env>,
}

enum PlaceState<'env> {
    Free,
    /// The file is being opened.
    Reserved,
    /// The engine lets only a socket that is not registered start to listen.
    Listening(OwnedDescriptor),
    Open(Resource<'env>),
    /// A child process, which is no file.
    Child(ChildHandle),
    /// A wait holds the child.
    Waiting,
}

impl Place<'_> {
    fn free(&mut self) {
        self.state = PlaceState::Free;
        self.generation = self.generation.checked_add(1).unwrap_or(1);
    }
}

/// The bytes that an operation gave, or nothing if they are in a granule, which is free again.
fn own_bytes(bytes: IoBuf<Buffers<'_>, Completed>) -> Output {
    bytes.narrow::<Heap, _>().map_or(Output::None, Output::Bytes)
}

/// The engine thread's side.
struct Owner<'a, 'env, 'r> {
    engine: &'a mut Engine<'env, Buffers<'r>>,
    /// Room for the address space of each reservation, and those that are in use.
    regions: &'r Regions,
    registered: Vec<Registered<'env, 'r>>,
    shared: &'a Shared,
    inbox: &'a Receiver<Request>,
    /// By the slot of the operation's cookie.
    pending: Vec<Option<Entry<'env>>>,
    files: Vec<Place<'env>>,
    streams: Streams<'env>,
    /// Requests for a child whose wait is being canceled. They run once the engine gives it back.
    held: Vec<Request>,
    stopping: bool,
}

impl<'a, 'env, 'r> Owner<'a, 'env, 'r> {
    fn new(
        engine: &'a mut Engine<'env, Buffers<'r>>,
        regions: &'r Regions,
        shared: &'a Shared,
        inbox: &'a Receiver<Request>,
    ) -> Result<Self, Error> {
        let pending = fallible::vec(engine.capacity(), || None)?;
        let files =
            fallible::vec(shared.capacity, || Place { generation: 1, state: PlaceState::Free })?;
        let streams = Streams::new(shared.capacity, engine.capacity())?;
        Ok(Self {
            engine,
            regions,
            registered: Vec::new(),
            shared,
            inbox,
            pending,
            files,
            streams,
            held: Vec::new(),
            stopping: false,
        })
    }

    fn run(mut self) {
        loop {
            let more = self.requests();
            if more {
                self.collect();
            }
            if more && self.stopping && self.engine.in_flight() == 0 {
                return;
            }
            if more {
                continue;
            }
            // Operations that end all the time would otherwise keep the streams waiting.
            self.take_streams();
            self.resume_streams();
            match self.engine.wait_event() {
                Ok(Activity::Completion(completion)) => self.finish(completion),
                Ok(Activity::Remote) => {}
                Ok(Activity::Stream) => self.take_streams(),
                Ok(Activity::Idle) if self.stopping => return,
                // Nothing can finish, so only a request can bring work.
                Ok(Activity::Idle) => match self.inbox.recv() {
                    Ok(request) => self.handle(request),
                    Err(_) => return,
                },
                Err(error) => {
                    self.shared.queue().failure = Some(error);
                    return;
                }
            }
        }
    }

    fn collect(&mut self) {
        while let Some(completion) = self.engine.reap() {
            self.finish(completion);
        }
        self.take_streams();
    }

    /// Handle what waits, up to a limit, and tell whether more may wait. Without the limit,
    /// callers that retry on a full engine would keep it from the completions that make room.
    fn requests(&mut self) -> bool {
        for _ in 0..QUEUED {
            let Ok(request) = self.inbox.try_recv() else { return false };
            self.handle(request);
        }
        true
    }

    fn handle(&mut self, request: Request) {
        let Some(request) = self.hold(request) else { return };
        // The caller waits for each answer, so nothing here can be undelivered.
        match request {
            Request::Submit(operation, tag, reply) => drop(reply.send(self.submit(operation, tag))),
            Request::Run(places, closure, reply) => {
                reply.send(self.run_closure(places, closure)).ok();
            }
            Request::Chain(steps, reply) => drop(reply.send(self.submit_chain(steps))),
            Request::Cancel(id, reply) => drop(reply.send(self.cancel(id))),
            Request::CancelTag(tag, reply) => drop(reply.send(self.cancel_tag(tag))),
            Request::Reserve(reply) => drop(reply.send(self.reserve())),
            Request::Attach(place, file, reply) => drop(reply.send(self.attach(place, file))),
            Request::Detach(file, reply) => drop(reply.send(self.detach(file))),
            Request::Signal(child, by, reply) => drop(reply.send(self.signal(child, by))),
            Request::Release(child, reply) => drop(reply.send(self.release(child))),
            Request::Reservation(granule, count, backing, reply) => {
                reply.send(self.reserve_memory(granule, count, backing)).ok();
            }
            Request::Name(socket, peer, reply) => drop(reply.send(self.name(socket, peer))),
            Request::Align(file, reply) => drop(reply.send(self.direct_align(file))),
            Request::Credit(id, items, reply) => drop(reply.send(self.credit(id, items))),
            Request::Shutdown => self.stop(),
        }
    }

    fn stop(&mut self) {
        if core::mem::replace(&mut self.stopping, true) {
            return;
        }
        for slot in 0..self.pending.len() {
            self.cancel_slot(slot);
        }
        self.cancel_streams();
    }

    fn submit(&mut self, operation: Operation, tag: u64) -> Result<OperationId, Error> {
        self.admit(1)?;
        let op = match operation {
            Operation::ReadVectored { file, offset, lens } => {
                let room = fallible::list(lens.len())?;
                let op = self.read_vectored(file, offset, &lens)?;
                let id = self.start(op, tag)?;
                if let Some(Some(entry)) = self.pending.get_mut(slot(id)) {
                    entry.parts = room;
                }
                return Ok(id);
            }
            Operation::Pipe => return self.submit_pipe(tag),
            Operation::File(operation) => return self.submit_file(operation, tag),
            Operation::Socket(operation) => return self.submit_socket(operation, tag),
            Operation::Process(operation) => return self.submit_process(operation, tag),
            Operation::Compute(operation) => return self.submit_compute(*operation, tag),
            Operation::Offload(places, closure) => {
                let offload =
                    self.engine.offload(places, closure).map_err(|rejected| rejected.error)?;
                return Ok(self.admitted(tag, Pending::Offload(offload), None));
            }
            Operation::Raw(operation) => return self.submit_raw(operation, tag),
            // It bounds the operation before it in a chain, and here is none.
            Operation::Deadline(_) => return Err(Error::new(ErrorKind::InvalidInput)),
            operation @ (Operation::Read { .. }
            | Operation::Write { .. }
            | Operation::WriteVectored { .. }
            | Operation::CopyRange { .. }
            | Operation::Splice { .. }
            | Operation::Transfer { .. }
            | Operation::Tee { .. }
            | Operation::Memory(_)
            | Operation::Device(_)
            | Operation::WaitWord { .. }
            | Operation::WakeWord { .. }
            | Operation::Sleep(_)) => self.plain(operation)?,
        };
        self.start(op, tag)
    }

    /// The operation of the engine, without any effect yet. `Unsupported` for one that needs more
    /// than its start, which a chain cannot have.
    fn plain(
        &mut self,
        operation: Operation,
    ) -> Result<SyscallOp<'env, 'static, Buffers<'r>>, Error> {
        Ok(match operation {
            Operation::Read { file, offset, len } => self.read(file, offset, len)?,
            Operation::Write { file, offset, data } => self.write(file, offset, data)?,
            Operation::WriteVectored { file, offset, data } => {
                self.write_vectored(file, offset, data)?
            }
            Operation::CopyRange { from, from_offset, to, to_offset, len } => {
                let (from, to) = (self.target(from)?, self.target(to)?);
                SyscallOp::CopyFileRange { from, from_offset, to, to_offset, len }
            }
            Operation::Splice { from, from_offset, to, to_offset, len } => {
                let (from, to) = (self.target(from)?, self.target(to)?);
                SyscallOp::Splice { from, from_offset, to, to_offset, len }
            }
            Operation::Transfer { from, from_offset, to, to_offset, len } => SyscallOp::Transfer {
                from: self.endpoint(from, from_offset)?,
                to: self.endpoint(to, to_offset)?,
                len,
            },
            Operation::Tee { from, to, len } => {
                SyscallOp::Tee { from: self.target(from)?, to: self.target(to)?, len }
            }
            Operation::WaitWord { word, expected } => SyscallOp::FutexWait { word, expected },
            Operation::WakeWord { word, most } => SyscallOp::FutexWake { word, max_waiters: most },
            Operation::Sleep(duration) => SyscallOp::Timeout { duration },
            Operation::File(mut operation) => {
                // A chain cannot borrow the directories that Windows paths start from.
                if operation.parents().iter().any(Option::is_some) {
                    return Err(Error::new(ErrorKind::Unsupported));
                }
                self.file_op(operation, [None, None])?
            }
            Operation::Socket(operation) => self.socket_op(operation)?,
            Operation::Memory(operation) => self.memory_op(operation)?,
            Operation::Device(operation) => self.device_op(operation)?,
            Operation::Raw(operation) if !operation.has_memory() => {
                self.raw_op(operation, &mut None)?
            }
            Operation::Deadline(duration) => SyscallOp::LinkTimeout { duration },
            Operation::ReadVectored { .. }
            | Operation::Pipe
            | Operation::Raw(_)
            | Operation::Process(_)
            | Operation::Compute(_)
            | Operation::Offload(..) => return Err(Error::new(ErrorKind::Unsupported)),
        })
    }

    /// Whether the host takes `count` more operations, with room for their completions.
    fn admit(&self, count: usize) -> Result<(), Error> {
        if self.stopping {
            return Err(Error::new(ErrorKind::Canceled));
        }
        let mut queue = self.shared.queue();
        if self.shared.capacity.saturating_sub(queue.untaken) < count {
            return Err(Error::new(ErrorKind::Busy));
        }
        queue.make_room(count)
    }

    fn submit_pipe(&mut self, tag: u64) -> Result<OperationId, Error> {
        let writer = self.reserve()?;
        match self.submit_opening(SyscallOp::Pipe { setup: PipeSetup::new() }, tag) {
            Ok(id) => {
                if let Some(Some(entry)) = self.pending.get_mut(slot(id)) {
                    entry.writer = Some(writer);
                }
                Ok(id)
            }
            Err(error) => {
                self.place(writer)?.free();
                Err(error)
            }
        }
    }

    fn start(
        &mut self,
        op: SyscallOp<'env, '_, Buffers<'r>>,
        tag: u64,
    ) -> Result<OperationId, Error> {
        let ticket = self.engine.submit(op).map_err(|rejected| rejected.error)?;
        Ok(self.admitted(tag, Pending::Running(ticket), None))
    }

    fn admitted(
        &mut self,
        tag: u64,
        pending: Pending<'env>,
        opened: Option<FileId>,
    ) -> OperationId {
        let cookie = pending.cookie();
        self.accepted();
        // The engine gives out no slot at or above its capacity.
        if let Some(place) = self.pending.get_mut(cookie.slot_index()) {
            *place = Some(Entry::new(tag, pending, opened));
        }
        id(cookie)
    }

    /// Start a closure that nothing but its own end reports.
    fn run_closure(
        &mut self,
        places: OffloadPlaces,
        closure: Box<dyn FnOnce() -> u64 + Send>,
    ) -> Result<(), Error> {
        if self.stopping {
            return Err(Error::new(ErrorKind::Canceled));
        }
        let offload = self.engine.offload(places, closure).map_err(|rejected| rejected.error)?;
        let pending = Pending::Offload(offload);
        if let Some(place) = self.pending.get_mut(pending.cookie().slot_index()) {
            *place = Some(Entry { quiet: true, ..Entry::new(0, pending, None) });
        }
        Ok(())
    }

    /// Count an accepted operation, for which `submit` made room.
    fn accepted(&self) {
        let mut queue = self.shared.queue();
        queue.untaken = queue.untaken.saturating_add(1);
    }

    fn cancel(&mut self, operation: OperationId) -> Result<(), Error> {
        if streams::is_stream(operation) {
            return self.cancel_stream(operation);
        }
        let slot = slot(operation);
        let pending = self.pending.get(slot).and_then(Option::as_ref);
        if pending.is_none_or(|entry| id(entry.pending.cookie()) != operation) {
            return Err(Error::new(ErrorKind::NotFound));
        }
        self.cancel_slot(slot);
        Ok(())
    }

    fn cancel_slot(&mut self, slot: usize) {
        let Some(place) = self.pending.get_mut(slot) else { return };
        *place = place.take().map(|entry| {
            let pending = match entry.pending {
                Pending::Running(ticket) => Pending::Canceling(self.engine.cancel(ticket), None),
                Pending::Offload(OffloadTicket { ticket, output }) => {
                    Pending::Canceling(self.engine.cancel(ticket), Some(output))
                }
                canceling @ Pending::Canceling(..) => canceling,
            };
            Entry { pending, ..entry }
        });
    }

    fn finish(&mut self, completion: charon::op::Completion<Buffers<'r>>) {
        let entry = self.pending.get_mut(completion.cookie.slot_index()).and_then(Option::take);
        if entry.as_ref().is_some_and(|entry| entry.quiet) {
            return;
        }
        let (tag, pending, place, writer, mut parts, files, lent) = match entry {
            Some(Entry { tag, pending, place, writer, parts, files, lent, quiet: _ }) => {
                (tag, Some(pending), place, writer, parts, files, lent)
            }
            None => (0, None, None, None, Vec::new(), Vec::new(), None),
        };
        let offloaded = match pending {
            Some(Pending::Offload(offload)) => Some(offload.output),
            Some(Pending::Canceling(_, output)) => output,
            Some(Pending::Running(_)) | None => None,
        };
        let memory = lent.map(raw::Lent::end);
        let mut outcome = completion.outcome;
        #[expect(
            clippy::wildcard_enum_match_arm,
            reason = "most operations give nothing but their outcome"
        )]
        let output = match completion.done {
            Done::Read(bytes)
            | Done::ReadDirect(bytes)
            | Done::Recv(bytes)
            | Done::GetXattr { buf: bytes, .. }
            | Done::FGetXattr { buf: bytes, .. } => own_bytes(bytes),
            Done::TransferBuffers { to, .. } => own_bytes(to),
            Done::RawFcntl | Done::RawIoctl => match outcome {
                TerminalOutcome::Completed(_) => memory.map_or(Output::None, Output::Item),
                TerminalOutcome::Failed { .. } | TerminalOutcome::Canceled { .. } => Output::None,
            },
            Done::RawUringCmd(bytes) => bytes.map_or(Output::None, own_bytes),
            Done::Readv(read) | Done::ReadvDirect(read) => {
                // `submit` made room for them.
                parts.extend(read.into_iter().filter_map(|part| part.narrow::<Heap, _>().ok()));
                Output::Parts(parts)
            }
            Done::Statx { metadata: Some(metadata), .. } => Output::Metadata(metadata),
            Done::PollReady(Some(events)) => Output::Value(events.bits().into()),
            Done::WatchVnode(Some(events)) => Output::Value(events.bits().into()),
            Done::SerialWait(Some(events)) => Output::Value(events.bits().into()),
            Done::I2cControl | Done::FutexWake => match outcome {
                TerminalOutcome::Completed(answer) => {
                    // It is no number of bytes.
                    outcome = TerminalOutcome::Completed(0);
                    Output::Value(answer.into())
                }
                TerminalOutcome::Failed { .. } | TerminalOutcome::Canceled { .. } => Output::None,
            },
            Done::Socket(file) | Done::Accept(file) | Done::OpenAt { file, .. } => {
                self.opened(place, file, &mut outcome)
            }
            Done::Pipe(ends) => {
                let (reader, end) = ends.unzip();
                let reader = self.opened(place, reader, &mut outcome);
                let end = self.opened(writer, end, &mut outcome);
                self.both(reader, end)
            }
            Done::RecvMsg { bufs, message } => {
                match (bufs.into_iter().next().map(IoBuf::narrow), message) {
                    (Some(Ok(bytes)), Some(message)) => Output::Datagram { bytes, message },
                    _ => Output::None,
                }
            }
            Done::RecvHandles(mut receipt) => self.received(files, receipt.take(), &mut outcome),
            Done::ResolveDns { buf, .. } => Output::Addresses(buf),
            Done::Spawn { child, .. } => self.spawned(place, child),
            Done::WaitChild { child, status } => self.waited(place, child, status, outcome),
            Done::SignalWait { info, .. } => {
                if matches!(outcome, TerminalOutcome::Completed(_)) {
                    // The size of the system's own record says nothing to a caller.
                    outcome = TerminalOutcome::Completed(0);
                }
                info.map_or(Output::None, Output::Signal)
            }
            Done::Listen => {
                if let Some(Err(error)) = place.map(|socket| self.listening(socket)) {
                    outcome = TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain };
                }
                Output::None
            }
            Done::Offload => {
                offloaded.and_then(|output| output.take().ok()).map_or(Output::None, Output::Value)
            }
            other => compute::computed(other),
        };
        self.end(Finished { id: id(completion.cookie), tag, outcome, output, more: false });
        for request in core::mem::take(&mut self.held) {
            self.handle(request);
        }
    }

    /// Queue the last completion of an operation, which `submit` left room for.
    fn end(&self, finished: Finished) {
        self.shared.queue().finished.push_back(finished);
        self.shared.ready.notify_one();
    }

    /// Put the file that an operation opened into its reserved place, or free the place. A
    /// file that the engine cannot register is closed, and the operation failed.
    fn opened(
        &mut self,
        place: Option<FileId>,
        file: Option<OwnedDescriptor>,
        outcome: &mut TerminalOutcome,
    ) -> Output {
        let registered = file.map(|file| self.engine.register(file).map_err(|(error, _)| error));
        let Some(id) = place else { return Output::None };
        let Ok(place) = self.place(id) else { return Output::None };
        match registered {
            Some(Ok(resource)) => {
                place.state = PlaceState::Open(resource);
                return Output::File(id);
            }
            Some(Err(error)) => {
                *outcome = TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain };
            }
            None => {}
        }
        place.free();
        Output::None
    }

    /// The two ends of a pipe. One without the other is closed.
    fn both(&mut self, reader: Output, writer: Output) -> Output {
        match (reader, writer) {
            (Output::File(reader), Output::File(writer)) => Output::Pipe(reader, writer),
            (Output::File(end), _) | (_, Output::File(end)) => {
                // It was registered just now, and nothing uses it.
                self.detach(end).ok();
                Output::None
            }
            _ => Output::None,
        }
    }

    /// Register a file again under its number. If that fails, the file is closed.
    fn restore(&mut self, file: FileId, descriptor: OwnedDescriptor) -> Result<(), Error> {
        let registered = self.engine.register(descriptor).map_err(|(error, _)| error);
        let place = self.place(file)?;
        match registered {
            Ok(resource) => {
                place.state = PlaceState::Open(resource);
                Ok(())
            }
            Err(error) => {
                place.free();
                Err(error)
            }
        }
    }

    fn reserve(&mut self) -> Result<FileId, Error> {
        if self.stopping {
            return Err(Error::new(ErrorKind::Canceled));
        }
        let (index, place) = (0_u32..)
            .zip(&mut self.files)
            .find(|(_, place)| matches!(place.state, PlaceState::Free))
            .ok_or(Error::new(ErrorKind::Busy))?;
        place.state = PlaceState::Reserved;
        Ok(FileId(u64::from(place.generation) << 32 | u64::from(index)))
    }

    /// Fill a reserved place. Without a file, or if this fails, the place is free again.
    fn attach(&mut self, reserved: FileId, file: Option<File>) -> Result<(), Error> {
        let registered = file.map(|file| {
            if self.stopping {
                return Err(Error::new(ErrorKind::Canceled));
            }
            #[cfg(windows)]
            let file = std::os::windows::io::OwnedHandle::from(file);
            #[cfg(not(windows))]
            let file = std::os::fd::OwnedFd::from(file);
            self.engine.register(file).map_err(|(error, _)| error)
        });
        let place = self.place(reserved)?;
        match registered.transpose() {
            Ok(Some(id)) => place.state = PlaceState::Open(id),
            Ok(None) => place.free(),
            Err(error) => {
                place.free();
                return Err(error);
            }
        }
        Ok(())
    }

    fn place(&mut self, file: FileId) -> Result<&mut Place<'env>, Error> {
        let index = usize::try_from(file.0 & u64::from(u32::MAX));
        index
            .ok()
            .and_then(|index| self.files.get_mut(index))
            .filter(|place| u64::from(place.generation) == file.0 >> 32)
            .ok_or_else(|| Error::new(ErrorKind::BadDescriptor))
    }

    fn file(&mut self, file: FileId) -> Result<Resource<'env>, Error> {
        match self.place(file)?.state {
            PlaceState::Open(id) => Ok(id),
            PlaceState::Listening(_) => Err(Error::new(ErrorKind::Busy)),
            PlaceState::Free
            | PlaceState::Reserved
            | PlaceState::Child(_)
            | PlaceState::Waiting => Err(Error::new(ErrorKind::BadDescriptor)),
        }
    }

    fn detach(&mut self, file: FileId) -> Result<(), Error> {
        let descriptor = self.take(file)?;
        self.place(file)?.free();
        drop(descriptor);
        Ok(())
    }

    /// Take a file back from the engine. The caller then frees its place or restores the file.
    fn take(&mut self, file: FileId) -> Result<OwnedDescriptor, Error> {
        let id = self.file(file)?;
        if self.streams.holds(file) {
            return Err(Error::new(ErrorKind::Busy));
        }
        self.engine.unregister(id)
    }
}

/// The slot of an operation in the engine, the reverse of [`id`].
const fn slot(operation: OperationId) -> usize {
    CompletionCookie::new_with_raw_value(operation.0.wrapping_sub(1)).slot_index()
}

/// The cookie's bits, moved up so that no operation is 0. No kind has the index 255, so
/// this never wraps.
const fn id(cookie: CompletionCookie) -> OperationId {
    OperationId(cookie.raw_value().wrapping_add(1))
}
