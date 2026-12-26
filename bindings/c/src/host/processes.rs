//! Child processes. The host keeps their handles in the places of files.

use charon::error::{Error, ErrorKind};
use charon::op::{OwnedDescriptor, Signal, SignalSet, SyscallOp, TerminalOutcome};
use charon::path::SignalBuf;
use charon::process::{ChildCommand, ChildHandle, ExitStatus, WaitMode};

use super::{
    Entry, FileId, HostError, Operation, OperationId, Output, Owner, Pending, PlaceState, Request,
    request,
};
use crate::fallible;

/// A child process that [`ProcessOperation::Spawn`] started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChildId(pub u64);

/// An operation on child processes.
#[derive(Debug)]
pub enum ProcessOperation {
    /// Start a program. [`command`] makes the command.
    Spawn {
        /// What to start.
        command: ChildCommand,
        /// The standard input, output and error of the child, or `None` for the null device. The
        /// host closes them once the operation started.
        files: [Option<FileId>; 3],
    },
    /// Wait until a child ends.
    Wait(ChildId, WaitMode),
    /// Wait for a signal to this process. [`signal`](Self::signal) makes it.
    Signal(SignalBuf),
}

impl ProcessOperation {
    /// Wait for one of `signals`, which [`block_signals`](super::block_signals) must have named
    /// before the host started.
    ///
    /// # Errors
    ///
    /// As for [`SignalBuf::new`].
    pub fn signal(signals: SignalSet) -> Result<Self, HostError> {
        Ok(Self::Signal(SignalBuf::new(signals)?))
    }
}

/// The command that runs `program`. `arguments` has each argument, and `environment` each
/// `NAME=value`, with a zero byte after it. An empty `directory` is that of this process.
///
/// # Errors
///
/// `InvalidInput` for a text without its zero byte, a variable without `=`, or what the system
/// cannot pass on, and `OutOfMemory`.
pub fn command(
    program: &[u8],
    arguments: &[u8],
    environment: &[u8],
    directory: &[u8],
    inherit: bool,
) -> Result<ChildCommand, HostError> {
    let mut command = ChildCommand::try_new(request::text(program)?)?;
    for argument in texts(arguments)? {
        command.arg(os_text(argument)?)?;
    }
    if inherit {
        command.inherit_env()?;
    }
    for variable in texts(environment)? {
        // Windows has variables whose name starts with `=`.
        let split = variable.iter().skip(1).position(|&byte| byte == b'=');
        let split = split.and_then(|at| at.checked_add(1));
        let (name, value) =
            split.and_then(|at| variable.split_at_checked(at)).ok_or_else(request::invalid)?;
        command.env(os_text(name)?, os_text(value.get(1..).unwrap_or_default())?)?;
    }
    if !directory.is_empty() {
        command.current_dir(request::text(directory)?);
    }
    Ok(command)
}

/// The texts of a block, each of which ends with a zero byte.
fn texts(block: &[u8]) -> Result<impl Iterator<Item = &[u8]>, HostError> {
    let block = match block {
        [] => None,
        [texts @ .., 0] => Some(texts),
        _ => return Err(request::invalid()),
    };
    Ok(block.into_iter().flat_map(|texts| texts.split(|&byte| byte == 0)))
}

#[cfg(not(windows))]
#[expect(clippy::unnecessary_wraps, reason = "text must be UTF-8 on Windows")]
fn os_text(text: &[u8]) -> Result<&std::ffi::OsStr, HostError> {
    Ok(std::os::unix::ffi::OsStrExt::from_bytes(text))
}

#[cfg(windows)]
fn os_text(text: &[u8]) -> Result<&str, HostError> {
    core::str::from_utf8(text).map_err(|_| request::invalid())
}

impl Owner<'_, '_, '_> {
    pub(super) fn submit_process(
        &mut self,
        operation: ProcessOperation,
        tag: u64,
    ) -> Result<OperationId, Error> {
        match operation {
            ProcessOperation::Spawn { command, files } => self.spawn(command, files, tag),
            ProcessOperation::Wait(child, mode) => self.wait_child(child, mode, tag),
            ProcessOperation::Signal(buf) => self.start(SyscallOp::SignalWait { buf }, tag),
        }
    }

    /// The child gets files that the engine has let go of: registration can make a pipe
    /// non-blocking, for the child too.
    fn spawn(
        &mut self,
        mut command: ChildCommand,
        files: [Option<FileId>; 3],
        tag: u64,
    ) -> Result<OperationId, Error> {
        let mut taken = fallible::list(files.len())?;
        let started = self
            .take_files(files, &mut taken, &mut command)
            .and_then(|()| self.submit_opening(SyscallOp::Spawn { command }, tag));
        for (file, descriptor) in taken {
            if started.is_ok() {
                self.place(file)?.free();
            } else {
                self.restore(file, descriptor)?;
            }
        }
        started
    }

    fn take_files(
        &mut self,
        files: [Option<FileId>; 3],
        taken: &mut Vec<(FileId, OwnedDescriptor)>,
        command: &mut ChildCommand,
    ) -> Result<(), Error> {
        let give = [ChildCommand::stdin, ChildCommand::stdout, ChildCommand::stderr];
        for (file, give) in files.into_iter().zip(give) {
            let Some(file) = file else { continue };
            // One file may be both the output and the error.
            if !taken.iter().any(|&(earlier, _)| earlier == file) {
                // `spawn` made room for it.
                taken.push((file, self.take(file)?));
            }
            if let Some((_, descriptor)) = taken.iter().find(|&&(earlier, _)| earlier == file) {
                give(command, copy(descriptor)?);
            }
        }
        Ok(())
    }

    /// Keep a request for a child whose wait is being canceled, or give it back to run now.
    pub(super) fn hold(&mut self, request: Request) -> Option<Request> {
        let child = match &request {
            Request::Signal(child, ..)
            | Request::Release(child, _)
            | Request::Submit(Operation::Process(ProcessOperation::Wait(child, _)), ..) => *child,
            Request::Submit(..)
            | Request::Run(..)
            | Request::Chain(..)
            | Request::Cancel(..)
            | Request::CancelTag(..)
            | Request::Reservation(..)
            | Request::Reserve(_)
            | Request::Attach(..)
            | Request::Detach(..)
            | Request::Name(..)
            | Request::Align(..)
            | Request::Credit(..)
            | Request::Shutdown => return Some(request),
        };
        let id = FileId(child.0);
        let waiting = self.place(id).is_ok_and(|place| matches!(place.state, PlaceState::Waiting));
        let canceling = |entry: &Entry<'_>| {
            entry.place == Some(id) && matches!(entry.pending, Pending::Canceling(..))
        };
        // Without memory the caller gets `Busy`.
        if waiting
            && self.pending.iter().flatten().any(canceling)
            && self.held.try_reserve(1).is_ok()
        {
            self.held.push(request);
            return None;
        }
        Some(request)
    }

    fn wait_child(
        &mut self,
        child: ChildId,
        mode: WaitMode,
        tag: u64,
    ) -> Result<OperationId, Error> {
        let id = FileId(child.0);
        self.child(child)?;
        let place = self.place(id)?;
        let PlaceState::Child(handle) = core::mem::replace(&mut place.state, PlaceState::Waiting)
        else {
            return Err(Error::new(ErrorKind::BadDescriptor));
        };
        match self.engine.submit(SyscallOp::WaitChild { child: handle, mode }) {
            Ok(ticket) => Ok(self.admitted(tag, Pending::Running(ticket), Some(id))),
            Err(rejected) => {
                if let SyscallOp::WaitChild { child, .. } = rejected.op {
                    self.place(id)?.state = PlaceState::Child(child);
                }
                Err(rejected.error)
            }
        }
    }

    /// Keep the child that started, or free its place.
    pub(super) fn spawned(&mut self, place: Option<FileId>, child: Option<ChildHandle>) -> Output {
        let Some(id) = place else { return Output::None };
        let Ok(place) = self.place(id) else { return Output::None };
        if let Some(child) = child {
            let pid = child.id();
            place.state = PlaceState::Child(child);
            return Output::Child(ChildId(id.0), pid);
        }
        place.free();
        Output::None
    }

    /// Take the child back after a wait. Its place is free once it is reaped.
    pub(super) fn waited(
        &mut self,
        place: Option<FileId>,
        child: ChildHandle,
        status: Option<ExitStatus>,
        outcome: TerminalOutcome,
    ) -> Output {
        if let Some(Ok(place)) = place.map(|id| self.place(id)) {
            if child.is_reaped() {
                place.free();
            } else {
                place.state = PlaceState::Child(child);
            }
        }
        match (status, outcome) {
            (Some(status), TerminalOutcome::Completed(_)) => Output::Exit(status),
            _ => Output::None,
        }
    }

    fn child(&mut self, child: ChildId) -> Result<&ChildHandle, Error> {
        match &self.place(FileId(child.0))?.state {
            PlaceState::Child(child) => Ok(child),
            PlaceState::Waiting => Err(Error::new(ErrorKind::Busy)),
            PlaceState::Free
            | PlaceState::Reserved
            | PlaceState::Listening(_)
            | PlaceState::Open(_) => Err(Error::new(ErrorKind::BadDescriptor)),
        }
    }

    pub(super) fn signal(&mut self, child: ChildId, signal: Option<Signal>) -> Result<(), Error> {
        let child = self.child(child)?;
        match signal {
            None => child.kill(),
            Some(signal) => send(child, signal),
        }
    }

    pub(super) fn release(&mut self, child: ChildId) -> Result<(), Error> {
        self.child(child)?;
        self.place(FileId(child.0))?.free();
        Ok(())
    }
}

#[cfg(not(windows))]
fn copy(descriptor: &OwnedDescriptor) -> Result<OwnedDescriptor, Error> {
    Ok(descriptor.try_clone()?)
}

#[cfg(windows)]
fn copy(descriptor: &OwnedDescriptor) -> Result<OwnedDescriptor, Error> {
    match descriptor {
        OwnedDescriptor::Handle(handle) => Ok(OwnedDescriptor::Handle(handle.try_clone()?)),
        // A child cannot use a socket as a standard handle.
        OwnedDescriptor::Socket(_) => Err(Error::new(ErrorKind::InvalidInput)),
    }
}

#[cfg(any(
    target_os = "linux",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
fn send(child: &ChildHandle, signal: Signal) -> Result<(), Error> {
    child.signal(signal)
}

#[cfg(not(any(
    target_os = "linux",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
)))]
const fn send(_: &ChildHandle, _: Signal) -> Result<(), Error> {
    Err(Error::new(ErrorKind::Unsupported))
}
