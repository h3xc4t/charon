//! Pipes and child processes on a [`Handle`].
//!
//! How dropped futures and a full engine behave: [`task::io`](super::io).

use core::future::{Future, poll_fn};
use core::pin::Pin;
use core::task::{Context, Poll, ready};

use super::handle::{Descriptor, Finished, Handle, Submission};
use super::io::{ByteSink, ByteSource, Failure, Sealed, Transfer, finish, mismatched};
use crate::buf::{Heap, IoBuf};
use crate::error::{Error, ErrorKind};
use crate::op::{Done, OwnedDescriptor, SyscallOp};
use crate::process::{ChildCommand, ChildHandle, ExitStatus, WaitMode};
use crate::resource::ResourceKind;
use crate::state::{Completed, Unsubmitted};

/// Event ports take no blocking pipe.
#[cfg(event_ports)]
fn make_nonblocking(end: &OwnedDescriptor) -> Result<(), Error> {
    crate::sys::unix::set_nonblocking(std::os::fd::AsFd::as_fd(end), true)
}

macro_rules! pipe_end {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone)]
        pub struct $name {
            handle: Handle,
            descriptor: Descriptor,
        }

        impl Sealed for $name {}

        impl $name {
            /// Hands one end of a pipe to the engine, such as one that a child
            /// has the other end of. On Windows it must be overlapped. illumos
            /// makes it nonblocking, also for duplicates of this end.
            ///
            /// # Errors
            ///
            /// Gives the descriptor back with the errors of
            /// [`Handle::attach`], or with [`ErrorKind::InvalidInput`] if it
            /// has positions, as a file.
            pub async fn from_descriptor(
                handle: &Handle,
                end: impl Into<OwnedDescriptor>,
            ) -> Result<Self, (Error, OwnedDescriptor)> {
                let end = end.into();
                let place = match handle.place() {
                    Ok(place) => place,
                    Err(error) => return Err((error, end)),
                };
                #[cfg(event_ports)]
                if let Err(error) = make_nonblocking(&end) {
                    return Err((error, end));
                }
                let descriptor = place.attach(end, Some(ResourceKind::Sequential)).await?;
                Ok(Self { handle: handle.clone(), descriptor })
            }
        }
    };
}

pipe_end! {
    /// The reading end of a pipe. A clone is the same end.
    PipeReader
}

pipe_end! {
    /// The writing end of a pipe. A clone is the same end, and the reader sees
    /// the end only after the last one is gone.
    PipeWriter
}

impl PipeReader {
    /// Reads up to the capacity of `buf`. No bytes mean that every writer is
    /// gone.
    pub fn read(&self, buf: IoBuf<Heap, Unsubmitted>) -> Transfer {
        let target = [self.descriptor.clone()];
        Transfer::read(self.handle.submit_with(target, buf, |buf, engine, [target]| {
            engine.queue(SyscallOp::Read { target, buf, offset: None })
        }))
    }
}

impl ByteSource for PipeReader {
    fn read_from(&self, _position: u64, buf: IoBuf<Heap, Unsubmitted>) -> Transfer {
        self.read(buf)
    }
}

impl PipeWriter {
    /// Writes the filled part of `buf`, or its beginning.
    pub fn write(&self, buf: IoBuf<Heap, Unsubmitted>) -> Transfer {
        let target = [self.descriptor.clone()];
        Transfer::write(self.handle.submit_with(target, buf, |buf, engine, [target]| {
            engine.queue(SyscallOp::Write { target, buf, offset: None })
        }))
    }

    /// Writes all of the filled part of `buf`.
    ///
    /// # Errors
    ///
    /// Those of [`ByteSink::write_all_to`].
    pub async fn write_all(
        &self,
        buf: IoBuf<Heap, Unsubmitted>,
    ) -> Result<IoBuf<Heap, Completed>, Failure> {
        self.write_all_to(0, buf).await
    }
}

impl ByteSink for PipeWriter {
    fn write_to(&self, _position: u64, buf: IoBuf<Heap, Unsubmitted>) -> Transfer {
        self.write(buf)
    }
}

/// Creates a pipe that children do not inherit.
///
/// On Windows the calling thread creates it, as a named pipe with a random
/// name, since anonymous pipes are not overlapped.
///
/// # Errors
///
/// The system's error. [`ErrorKind::Busy`] and [`ErrorKind::LimitReached`] if
/// the engine has no place for the operation or the two ends.
pub async fn pipe(handle: &Handle) -> Result<(PipeReader, PipeWriter), Failure> {
    let place = || handle.place().map_err(Failure::refused);
    let (reading, writing) = (place()?, place()?);
    #[cfg(unix)]
    let (reader, writer) = {
        let created = handle.submit_with([], (), |(), engine, []| {
            engine.queue(SyscallOp::Pipe { setup: crate::process::PipeSetup::new() })
        });
        let Done::Pipe(Some(ends)) = finish(created).await? else {
            return Err(mismatched());
        };
        ends
    };
    #[cfg(windows)]
    let (reader, writer) = crate::sys::os::create_overlapped_pipe().map_err(Failure::refused)?;
    let refused = |(error, _end)| Failure::refused(error);
    #[cfg(event_ports)]
    for end in [&reader, &writer] {
        make_nonblocking(end).map_err(Failure::refused)?;
    }
    let kind = Some(ResourceKind::Sequential);
    let (reader, writer) = (reading.attach(reader, kind), writing.attach(writer, kind));
    Ok((
        PipeReader { handle: handle.clone(), descriptor: reader.await.map_err(refused)? },
        PipeWriter { handle: handle.clone(), descriptor: writer.await.map_err(refused)? },
    ))
}

#[derive(Debug)]
enum Life {
    Held(ChildHandle),
    /// The operation holds the handle.
    Waiting(Submission),
    Ended(ExitStatus),
    /// The engine ended with the handle.
    Lost(Error),
}

/// A child process.
///
/// Dropping it neither ends nor reaps the child, as for
/// [`std::process::Child`].
#[derive(Debug)]
pub struct Child {
    handle: Handle,
    life: Life,
    id: u32,
}

impl Child {
    /// Starts `command`. Dropping the future ends a child that has just
    /// started.
    ///
    /// # Errors
    ///
    /// The system's error, also that of the program not being found.
    pub async fn spawn(handle: &Handle, command: ChildCommand) -> Result<Self, Failure> {
        let spawned = handle.submit_with([], command, |command, engine, []| {
            engine.queue(SyscallOp::Spawn { command })
        });
        let Done::Spawn { child: Some(child), .. } = finish(spawned).await? else {
            return Err(mismatched());
        };
        Ok(Self::from_handle(handle, child))
    }

    /// Takes over a child that was started in another way, for which
    /// [`ChildHandle::from_child`] gives the handle.
    #[must_use]
    pub fn from_handle(handle: &Handle, child: ChildHandle) -> Self {
        Self { handle: handle.clone(), id: child.id(), life: Life::Held(child) }
    }

    /// The process identifier, which the system can use again after
    /// [`wait`](Self::wait).
    #[must_use]
    pub const fn id(&self) -> u32 {
        self.id
    }

    /// Waits until the child ends, and reaps it. Later calls return the same
    /// status.
    ///
    /// Dropping the future loses nothing: the next call goes on waiting.
    ///
    /// # Errors
    ///
    /// The system's error, and [`ErrorKind::Unsupported`] on illumos and
    /// Solaris. After [`ErrorKind::Busy`] the call can be repeated.
    /// After the end of the engine no call can succeed.
    pub async fn wait(&mut self) -> Result<ExitStatus, Failure> {
        poll_fn(|context| self.poll_wait(context)).await
    }

    fn poll_wait(&mut self, context: &mut Context<'_>) -> Poll<Result<ExitStatus, Failure>> {
        let submission = match &mut self.life {
            Life::Waiting(submission) => submission,
            Life::Ended(status) => return Poll::Ready(Ok(*status)),
            Life::Lost(error) => return Poll::Ready(Err(Failure::refused(*error))),
            Life::Held(_) => {
                let lost = Life::Lost(Error::new(ErrorKind::Other));
                if let Life::Held(child) = core::mem::replace(&mut self.life, lost)
                    && let Err(failure) = self.start(child)
                {
                    return Poll::Ready(Err(failure));
                }
                let Life::Waiting(submission) = &mut self.life else {
                    return Poll::Ready(Err(mismatched()));
                };
                submission
            }
        };
        let ended = ready!(Pin::new(submission).poll(context));
        Poll::Ready(self.settle(ended))
    }

    fn start(&mut self, child: ChildHandle) -> Result<(), Failure> {
        let submitted = self.handle.submit_with([], child, |child, engine, []| {
            engine.queue(SyscallOp::WaitChild { child, mode: WaitMode::Reap })
        });
        match submitted {
            Ok(submission) => {
                self.life = Life::Waiting(submission);
                Ok(())
            }
            Err((error, child)) => {
                self.life = Life::Held(child);
                Err(Failure::refused(error))
            }
        }
    }

    /// Takes the handle back from a wait that has ended.
    fn settle(&mut self, ended: Result<Finished, Error>) -> Result<ExitStatus, Failure> {
        let ended = ended.inspect_err(|error| self.life = Life::Lost(*error));
        let Finished { outcome, done } = match ended {
            Ok(finished) => finished,
            Err(error) => return Err(Failure::abandoned(error)),
        };
        let Done::WaitChild { child, status } = done else { return Err(mismatched()) };
        if let Some(status) = status {
            self.life = Life::Ended(status);
            return Ok(status);
        }
        self.life = Life::Held(child);
        let error = outcome.to_result().err().unwrap_or(Error::new(ErrorKind::Other));
        Err(Failure { error, outcome, buf: None })
    }

    /// The handle, after a wait in progress was canceled. `None` if the child
    /// has been reaped.
    async fn held(&mut self) -> Result<Option<&ChildHandle>, Error> {
        if let Life::Waiting(submission) = &mut self.life {
            submission.cancel();
            let ended = submission.await;
            // Whether the child has ended or not, `life` says so.
            self.settle(ended).ok();
        }
        match &self.life {
            Life::Held(child) => Ok(Some(child)),
            Life::Ended(_) => Ok(None),
            Life::Lost(error) => Err(*error),
            Life::Waiting(_) => Err(Error::new(ErrorKind::Other)),
        }
    }

    /// Ends the child at once, as [`ChildHandle::kill`] does. Does nothing if
    /// it has been reaped. It still has to be waited for.
    ///
    /// # Errors
    ///
    /// Those of [`ChildHandle::kill`], or the error that ended the engine.
    pub async fn kill(&mut self) -> Result<(), Error> {
        self.held().await?.map_or(Ok(()), ChildHandle::kill)
    }

    /// Sends `signal` to the child. Does nothing if it has been reaped.
    ///
    /// # Errors
    ///
    /// Those of [`ChildHandle::signal`], or the error that ended the engine.
    #[cfg(any(target_os = "linux", kqueue))]
    pub async fn signal(&mut self, signal: crate::op::Signal) -> Result<(), Error> {
        self.held().await?.map_or(Ok(()), |child| child.signal(signal))
    }
}

#[cfg(all(test, any(target_os = "linux", kqueue, event_ports, windows), not(miri)))]
#[path = "../../tests/kernel/portable/task_process.rs"]
mod tests;
