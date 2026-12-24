//! Redox event-scheme readiness. The kernel reports an fd, integer flags
//! and a cookie. Each operation has its own duplicate and unregisters at
//! completion; queued events from a canceled operation cannot name its
//! successor. A nonblocking pipe wakes the queue from other threads. UDP
//! messages pass through one buffer of the driver's (`docs/quirks.md`, "UDP
//! on Redox").

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use core::time::Duration;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

use rustix::fs::{FileType, Mode, OFlags, fstat};
use rustix::io::Errno;
use syscall::{EVENT_TIMEOUT_ID, EventFlags};

use super::unix::redox;
use super::{
    Direction, Driver as DriverTrait, Event, HeldDescriptor, RawBufs, Ready, RecvMsg, Request,
    SendMsg, Start, Wait,
};
use crate::backend::Backend;
use crate::cookie::CompletionCookie;
use crate::coverage::{self, Os};
use crate::error::{Error, ErrorKind};
use crate::op::{PollInterest, SyscallOpKind};
use crate::slots::BySlot;
use crate::timers::Timers;

const WORD: usize = size_of::<usize>();
const RECORD: usize = 3 * WORD;
const _: () = assert!(RECORD == size_of::<syscall::Event>() && WORD == size_of::<u64>());

/// `syscall::Event` with its flags as the integer the kernel writes.
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod)]
struct RawEvent {
    id: usize,
    flags: usize,
    data: u64,
}

const _: () = {
    use core::mem::offset_of;
    assert!(size_of::<RawEvent>() == RECORD);
    assert!(offset_of!(RawEvent, id) == offset_of!(syscall::Event, id));
    assert!(offset_of!(RawEvent, flags) == offset_of!(syscall::Event, flags));
    assert!(offset_of!(RawEvent, data) == offset_of!(syscall::Event, data));
};
const WAKE: CompletionCookie = CompletionCookie::internal(1);

const fn record(id: usize, flags: usize, data: u64) -> [u8; RECORD] {
    bytemuck::must_cast(RawEvent { id, flags, data })
}

fn write_record(queue: BorrowedFd<'_>, id: usize, flags: usize, data: u64) -> Result<(), Errno> {
    match rustix::io::write(queue, &record(id, flags, data))? {
        RECORD => Ok(()),
        _ => Err(Errno::IO),
    }
}

fn fd_id(fd: BorrowedFd<'_>) -> Result<usize, Errno> {
    usize::try_from(fd.as_raw_fd()).map_err(|_| Errno::BADF)
}

fn associate(
    queue: BorrowedFd<'_>,
    fd: BorrowedFd<'_>,
    flags: EventFlags,
    cookie: CompletionCookie,
) -> Result<(), Errno> {
    write_record(queue, fd_id(fd)?, flags.bits(), cookie.raw_value())
}

#[derive(Debug)]
pub(crate) struct Wake {
    // Every clone keeps a reader alive so a late remote wake cannot SIGPIPE.
    read: OwnedFd,
    write: OwnedFd,
}

impl Wake {
    pub(crate) fn new() -> Result<Self, Error> {
        use rustix::pipe::{PipeFlags, pipe_with};
        let (read, write) = pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK)?;
        Ok(Self { read, write })
    }

    pub(crate) fn try_clone(&self) -> Result<Self, Error> {
        Ok(Self { read: self.read.try_clone()?, write: self.write.try_clone()? })
    }

    pub(crate) fn notify(&self) {
        while matches!(rustix::io::write(&self.write, &[1]), Err(Errno::INTR)) {}
    }
}

#[derive(Debug)]
struct Pending {
    descriptor: HeldDescriptor,
    interest: PollInterest,
    work: Work,
}

#[derive(Debug)]
enum Work {
    Transfer(RawBufs),
    /// Accepts one connection, as the descriptor the engine adopts.
    Accept,
    /// Reports what `poll(2)` sees.
    Poll,
    SendDatagram(SendMsg),
    ReceiveDatagram(RecvMsg),
}

impl Pending {
    const fn flags(&self) -> EventFlags {
        let mut flags = EventFlags::EVENT_HUP.union(EventFlags::EVENT_ERR);
        if self.interest.contains(PollInterest::IN) {
            flags = flags.union(EventFlags::EVENT_READ);
        }
        if self.interest.contains(PollInterest::OUT) {
            flags = flags.union(EventFlags::EVENT_WRITE);
        }
        flags
    }

    /// `datagram` is the driver's [`redox::MAX_RECEIVE`] bytes.
    fn attempt(&self, datagram: &mut [u8]) -> Result<Ready, Errno> {
        let fd = self.descriptor.borrow();
        let bufs = match self.work {
            Work::Transfer(ref bufs) => bufs,
            Work::Accept => return super::unix::accept_nowait(fd).map(Ready::from),
            Work::Poll => return super::unix::poll_now(fd, self.interest).map(Ready::from),
            Work::SendDatagram(ref message) => {
                return redox::send_datagram(fd, message, datagram).map(Ready::from);
            }
            Work::ReceiveDatagram(ref message) => {
                return redox::receive_datagram(fd, message, datagram);
            }
        };
        let direction = if self.interest.contains(PollInterest::OUT) {
            Direction::Write
        } else {
            Direction::Read
        };
        // The raw Redox syscall keeps kernel-only buffers out of Rust references.
        let moved = redox::each_segment(bufs, |buf, _| {
            let count = redox::transfer_nowait(fd, buf, direction)?;
            Ok((count, count == crate::num::usize_from(buf.len)))
        })?;
        u32::try_from(moved).map(Ready::from).map_err(|_| Errno::IO)
    }
}

#[derive(Debug)]
pub(crate) struct Driver<'env> {
    queue: OwnedFd,
    wake: &'env Wake,
    pending: BySlot<Pending>,
    ready: VecDeque<Event>,
    timers: Timers,
    /// One datagram on its way to or from an operation's buffers.
    datagram: Box<[u8]>,
}

impl<'env> Driver<'env> {
    pub(crate) fn new(wake: &'env Wake, capacity: usize) -> Result<Self, Error> {
        let queue =
            rustix::fs::open(c"/scheme/event", OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())?;
        associate(queue.as_fd(), wake.read.as_fd(), EventFlags::EVENT_READ, WAKE)?;
        Ok(Self {
            queue,
            wake,
            pending: BySlot::new(capacity)?,
            ready: crate::fallible::deque(capacity)?,
            timers: Timers::new(capacity)?,
            datagram: crate::fallible::boxed_slice(redox::MAX_RECEIVE, |_| 0)?,
        })
    }

    pub(crate) fn readiness_fd(&self) -> Result<OwnedFd, Error> {
        Ok(self.queue.try_clone()?)
    }

    pub(crate) fn readiness_timeout(&mut self) -> Option<Duration> {
        self.timers.next_timeout()
    }

    fn unregister(&self, pending: &Pending) {
        associate(self.queue.as_fd(), pending.descriptor.borrow(), EventFlags::empty(), WAKE).ok();
    }

    fn finish(&mut self, cookie: CompletionCookie) -> Option<Pending> {
        let pending = self.pending.remove(cookie)?;
        self.unregister(&pending);
        Some(pending)
    }

    fn on_ready(&mut self, id: usize, cookie: CompletionCookie, out: &mut VecDeque<Event>) {
        let Some(pending) = self.pending.get(cookie) else {
            return;
        };
        if fd_id(pending.descriptor.borrow()) != Ok(id) {
            return;
        }
        let result = match pending.attempt(&mut self.datagram) {
            Err(Errno::AGAIN | Errno::INTR) => {
                // Registration is persistent, but re-register to check current readiness.
                match associate(
                    self.queue.as_fd(),
                    pending.descriptor.borrow(),
                    pending.flags(),
                    cookie,
                ) {
                    Ok(()) => return,
                    Err(error) => Err(error.into()),
                }
            }
            result => result.map_err(Error::from),
        };
        self.finish(cookie);
        out.push_back(completion(cookie, &result));
    }

    fn drain_wake(&self) -> Result<(), Error> {
        let mut bytes = [0; 256];
        match rustix::io::read(&self.wake.read, &mut bytes) {
            Ok(_) | Err(Errno::AGAIN | Errno::INTR) => {}
            Err(error) => return Err(error.into()),
        }
        // A bounded drain may leave bytes behind: ask the kernel to check again.
        associate(self.queue.as_fd(), self.wake.read.as_fd(), EventFlags::EVENT_READ, WAKE)?;
        Ok(())
    }
}

const fn completion(cookie: CompletionCookie, result: &Result<Ready, Error>) -> Event {
    match *result {
        Ok(Ready { bytes, message, .. }) => Event { message, ..Event::new(cookie, Ok(bytes)) },
        Err(error) => Event::new(cookie, Err(error)),
    }
}

impl DriverTrait for Driver<'_> {
    fn backend(&self) -> Backend {
        Backend::RedoxEvent
    }

    fn supports(&self, kind: SyscallOpKind) -> bool {
        // The engine re-arms single shots for the streams.
        !matches!(
            kind,
            SyscallOpKind::RecvMultishot
                | SyscallOpKind::ReadMultishot
                | SyscallOpKind::AcceptMultishot
        ) && coverage::native(Backend::RedoxEvent, Os::Redox).contains(kind)
    }

    #[expect(clippy::too_many_lines, reason = "exhaustive request admission")]
    fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
        if let Request::Timeout { duration } = *request {
            return if self.timers.add(cookie, duration) {
                Start::Accepted
            } else {
                Start::Rejected(Error::new(ErrorKind::Busy))
            };
        }
        let (target, work, interest, socket_only) = match *request {
            Request::Read { target, buf, offset: None } => {
                (target, Work::Transfer(RawBufs::one(buf)), PollInterest::IN, false)
            }
            Request::Write { target, buf, offset: None } => {
                (target, Work::Transfer(RawBufs::one(buf)), PollInterest::OUT, false)
            }
            Request::Accept { target } => (target, Work::Accept, PollInterest::IN, true),
            Request::Recv { target, buf } => {
                (target, Work::Transfer(RawBufs::one(buf)), PollInterest::IN, true)
            }
            Request::Send { target, buf } => {
                (target, Work::Transfer(RawBufs::one(buf)), PollInterest::OUT, true)
            }
            Request::Readv { target, bufs, offset: None } => {
                (target, Work::Transfer(bufs), PollInterest::IN, false)
            }
            Request::Writev { target, bufs, offset: None } => {
                (target, Work::Transfer(bufs), PollInterest::OUT, false)
            }
            Request::PollReady { target, interest } => {
                if interest.contains(PollInterest::PRI) {
                    return Start::Rejected(Error::new(ErrorKind::Unsupported));
                }
                (target, Work::Poll, interest, false)
            }
            Request::SendMsg { target, message } => {
                (target, Work::SendDatagram(message), PollInterest::OUT, true)
            }
            Request::RecvMsg { target, message } => {
                (target, Work::ReceiveDatagram(message), PollInterest::IN, true)
            }
            Request::Read { .. }
            | Request::Write { .. }
            | Request::ReadDirect { .. }
            | Request::WriteDirect { .. }
            | Request::Readv { .. }
            | Request::Writev { .. }
            | Request::ReadvDirect { .. }
            | Request::WritevDirect { .. }
            | Request::SendHandles { .. }
            | Request::RecvHandles { .. }
            | Request::SendZeroCopy { .. }
            | Request::SendMsgZeroCopy { .. }
            | Request::Socket { .. }
            | Request::AcceptMultishot { .. }
            | Request::RecvMultishot { .. }
            | Request::ReadMultishot { .. }
            | Request::Connect { .. }
            | Request::Bind { .. }
            | Request::Listen { .. }
            | Request::SetOption { .. }
            | Request::Shutdown { .. }
            | Request::PipeConnect { .. }
            | Request::PipeDisconnect { .. }
            | Request::LockFile { .. }
            | Request::UnlockFile { .. }
            | Request::SerialControl { .. }
            | Request::SerialDrain { .. }
            | Request::SerialWait { .. }
            | Request::I2cControl { .. }
            | Request::FenceWait { .. }
            | Request::WatchVnode { .. }
            | Request::OpenAt { .. }
            | Request::Close { .. }
            | Request::Statx { .. }
            | Request::MkdirAt { .. }
            | Request::UnlinkAt { .. }
            | Request::RenameAt { .. }
            | Request::Truncate { .. }
            | Request::SymlinkAt { .. }
            | Request::LinkAt { .. }
            | Request::FileAdvise { .. }
            | Request::SyncFileRange { .. }
            | Request::GetXattr { .. }
            | Request::SetXattr { .. }
            | Request::FGetXattr { .. }
            | Request::FSetXattr { .. }
            | Request::FsSync { .. }
            | Request::RawFcntl { .. }
            | Request::RawIoctl { .. }
            | Request::RawUringCmd { .. }
            | Request::Fallocate { .. }
            | Request::Splice { .. }
            | Request::Tee { .. }
            | Request::CopyFileRange { .. }
            | Request::MemCopy { .. }
            | Request::MemAdvise { .. }
            | Request::Vm { .. }
            | Request::MemMap { .. }
            | Request::Timeout { .. }
            | Request::LinkTimeout { .. }
            | Request::SignalWait { .. }
            | Request::ResolveDns { .. }
            | Request::Pipe { .. }
            | Request::WaitChild { .. }
            | Request::Spawn { .. }
            | Request::FutexWait { .. }
            | Request::FutexWake { .. } => return Start::Declined,
            #[cfg(feature = "crypto")]
            Request::Crypto(_) => return Start::Declined,
            #[cfg(feature = "compression")]
            Request::Compression(_) => return Start::Declined,
            #[cfg(feature = "checksum")]
            Request::Checksum(_) => return Start::Declined,
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Request::Transform(_) => return Start::Declined,
        };
        // TCP does not implement fstat; relibc's SO_TYPE identifies TCP
        // and Unix stream scheme handles by their path. Only ordinary pipe
        // I/O needs the file type probe.
        let polls = matches!(work, Work::Poll);
        let datagram = match work {
            Work::SendDatagram(ref message) => Some(redox::check_send(target.descriptor, message)),
            Work::ReceiveDatagram(_) => Some(redox::check_udp(target.descriptor)),
            Work::Transfer(_) | Work::Accept | Work::Poll => None,
        };
        if let Some(Err(error)) = datagram {
            return Start::Rejected(error);
        }
        if !polls
            && datagram.is_none()
            && rustix::net::sockopt::socket_type(target.descriptor)
                != Ok(rustix::net::SocketType::STREAM)
        {
            if socket_only {
                return Start::Declined;
            }
            let stat = match fstat(target.descriptor) {
                Ok(stat) => stat,
                Err(error) => return Start::Rejected(error.into()),
            };
            if FileType::from_raw_mode(stat.st_mode) != FileType::Fifo {
                return Start::Declined;
            }
        }
        match super::unix::is_nonblocking(target.descriptor) {
            Ok(nonblocking) if nonblocking || polls => {}
            Ok(_) => return Start::Declined,
            Err(error) => return Start::Rejected(error),
        }
        let descriptor = match target.duplicate() {
            Ok(descriptor) => descriptor,
            Err(error) => return Start::Rejected(error),
        };
        let pending = Pending { descriptor, interest, work };
        // F_GETFL on Redox pipes does not identify their access end. An
        // immediate nonblocking attempt reports EBADF even if the wrong end
        // would never generate the requested event. Successful I/O is accepted.
        match pending.attempt(&mut self.datagram) {
            Err(Errno::AGAIN | Errno::INTR) => {}
            result => {
                self.ready.push_back(completion(cookie, &result.map_err(Error::from)));
                return Start::Accepted;
            }
        }
        if let Err(error) =
            associate(self.queue.as_fd(), pending.descriptor.borrow(), pending.flags(), cookie)
        {
            self.unregister(&pending);
            return Start::Rejected(error.into());
        }
        match self.pending.insert(cookie, pending) {
            Ok(()) => Start::Accepted,
            Err(pending) => {
                self.unregister(&pending);
                Start::Rejected(Error::new(ErrorKind::Busy))
            }
        }
    }

    fn cancel(&mut self, cookie: CompletionCookie) {
        if self.finish(cookie).is_some() || self.timers.cancel(cookie) {
            self.ready.push_back(Event::canceled(cookie));
        }
    }

    fn poll(&mut self, out: &mut VecDeque<Event>, wait: Wait) -> Result<(), Error> {
        out.append(&mut self.ready);
        self.timers.expire(out);
        let timeout = if wait == Wait::Yes && out.is_empty() {
            self.timers.next_timeout()
        } else {
            Some(Duration::ZERO)
        };
        // The event scheme consumes a relative, millisecond timeout on the next blocking read.
        let (flags, duration) = timeout.map_or((0, 0), |duration| {
            (
                EventFlags::EVENT_READ.bits(),
                usize::try_from(duration.as_nanos().div_ceil(1_000_000)).unwrap_or(usize::MAX),
            )
        });
        write_record(
            self.queue.as_fd(),
            EVENT_TIMEOUT_ID,
            flags,
            crate::num::u64_from_usize(duration),
        )?;
        let mut bytes = [0; 64 * RECORD];
        let count = match rustix::io::read(&self.queue, &mut bytes) {
            Ok(count) => count,
            Err(Errno::INTR | Errno::AGAIN) => 0,
            Err(error) => return Err(error.into()),
        };
        let records = bytes.get(..count).ok_or(Error::new(ErrorKind::Other))?;
        let (records, remainder) = records.as_chunks::<RECORD>();
        if !remainder.is_empty() {
            return Err(Error::new(ErrorKind::Other));
        }
        for record in records {
            let RawEvent { id, flags, data } = bytemuck::must_cast(*record);
            if id == EVENT_TIMEOUT_ID {
                continue;
            }
            if EventFlags::from_bits(flags).is_none() {
                return Err(Error::new(ErrorKind::Other));
            }
            let cookie = CompletionCookie::new_with_raw_value(data);
            if cookie == WAKE && fd_id(self.wake.read.as_fd()) == Ok(id) {
                self.drain_wake()?;
            } else if !cookie.is_internal() {
                self.on_ready(id, cookie, out);
            }
        }
        self.timers.expire(out);
        Ok(())
    }
}
