//! Kernel POSIX AIO with kqueue completion (`SIGEV_KEVENT`) on FreeBSD.
//!
//! A registered secondary for explicitly-offset reads and writes and for
//! `fsync` on registered regular files. Every request names this driver's
//! own kqueue in `sigev_notify_kqueue` and its engine slot in
//! `sigev_value`; the kernel adds a one-shot `EVFILT_AIO` registration
//! whose identifier is the `aiocb`. The primary kqueue watches this queue
//! with a level `EVFILT_READ`, so a completion wakes the engine, which
//! drains the queue through [`DriverTrait::poll`].
//!
//! The `aiocb`, its buffer and its descriptor stay in the slot until the
//! terminal event, including after `aio_cancel`: a canceled request still
//! posts its event, with `ECANCELED`. `aio_return` runs exactly once per
//! event and frees the kernel's job. Positioned writes to an `O_APPEND`
//! descriptor and stream-position transfers are declined to the pool.
#![allow(unsafe_code, reason = "POSIX AIO and kevent system calls")]

use alloc::collections::VecDeque;
use core::mem::MaybeUninit;
use core::ptr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

use rustix::event::kqueue::{Event as KEvent, EventFilter, EventFlags, kevent, kqueue};

use super::secondary::RegistrationNamespace;
use super::{Driver as DriverTrait, Event, HeldDescriptor, RawBuf, Request, Start, Target, Wait};
use crate::backend::Backend;
use crate::cookie::CompletionCookie;
use crate::coverage::{self, Os};
use crate::error::{Error, ErrorKind};
use crate::num::usize_from;
use crate::op::{OwnedDescriptor, SyscallOpKind};
use crate::slots::BySlot;

/// The backend this build's driver is.
const BACKEND: Backend = Backend::BsdKernelAio;

/// Most completions taken from the AIO queue per `kevent`.
const EVENTS: usize = 64;

/// The `udata` of the primary's watch on this queue: never a slot, so the
/// primary's readiness handler ignores it.
const WATCH: usize = usize::MAX;

/// What a request asks the kernel to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Read,
    Write,
    Sync { data_only: bool },
}

/// One request: the control block the kernel references until its event.
struct Pending {
    cb: libc::aiocb,
    _descriptor: HeldDescriptor,
    len: u32,
}

impl core::fmt::Debug for Pending {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Pending")
            .field("fd", &self.cb.aio_fildes)
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

/// Registered secondary driver. The engine thread submits, cancels and
/// drains it; the primary kqueue only reports that it has events.
#[derive(Debug)]
pub(crate) struct Driver<'env> {
    kq: OwnedFd,
    _primary: BorrowedFd<'env>,
    pending: BySlot<Pending>,
}

impl<'env> Driver<'env> {
    /// Creates the AIO queue and has the primary kqueue `primary` watch it.
    pub(crate) fn new(capacity: usize, primary: BorrowedFd<'env>) -> Result<Self, Error> {
        if capacity == 0 {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        let kq = kqueue()?;
        let watch = KEvent::new(
            EventFilter::Read(kq.as_raw_fd()),
            EventFlags::ADD,
            ptr::without_provenance_mut(WATCH),
        );
        // SAFETY: the watched queue stays open while the primary exists:
        // closing it on drop removes the registration.
        unsafe { kevent::<_, &mut [KEvent; 0]>(primary, &[watch], &mut [], None) }?;
        Ok(Self { kq, _primary: primary, pending: BySlot::new(capacity) })
    }

    /// Records registered regular files.
    pub(crate) fn register_file(
        descriptor: &OwnedDescriptor,
        namespace: &mut RegistrationNamespace,
    ) {
        let regular = rustix::fs::fstat(descriptor.as_fd()).is_ok_and(|stat| {
            rustix::fs::FileType::from_raw_mode(stat.st_mode) == rustix::fs::FileType::RegularFile
        });
        if regular {
            namespace.record_registered(BACKEND);
        } else {
            namespace.record_declined(BACKEND);
        }
    }

    pub(crate) fn unregister_file(namespace: &mut RegistrationNamespace) {
        namespace.clear(BACKEND);
    }

    fn submit(
        &mut self,
        cookie: CompletionCookie,
        target: Target<'_>,
        buf: Option<RawBuf>,
        offset: u64,
        op: Op,
    ) -> Start {
        let Ok(offset) = libc::off_t::try_from(offset) else {
            return Start::Rejected(Error::new(ErrorKind::InvalidInput));
        };
        if op == Op::Write {
            match rustix::fs::fcntl_getfl(target.descriptor) {
                Ok(flags) if flags.contains(rustix::fs::OFlags::APPEND) => return Start::Declined,
                Ok(_) => {}
                Err(error) => return Start::Rejected(error.into()),
            }
        }
        let descriptor = match target.persist() {
            Ok(descriptor) => descriptor,
            Err(error) => return Start::Rejected(error),
        };
        // SAFETY: `aiocb` is a C struct of integers and pointers, for which
        // all zero bytes are the documented empty value.
        let mut cb: libc::aiocb = unsafe { core::mem::zeroed() };
        cb.aio_fildes = target.descriptor.as_raw_fd();
        cb.aio_offset = offset;
        if let Some(buf) = buf {
            cb.aio_buf = buf.ptr.as_ptr().cast();
            cb.aio_nbytes = usize_from(buf.len);
        }
        cb.aio_sigevent.sigev_notify = libc::SIGEV_KEVENT;
        cb.aio_sigevent.sigev_signo = self.kq.as_raw_fd();
        cb.aio_sigevent.sigev_value = libc::sigval {
            sival_ptr: ptr::without_provenance_mut(usize_from(cookie.slot().value())),
        };
        let len = buf.map_or(0, |buf| buf.len);
        if self.pending.insert(cookie, Pending { cb, _descriptor: descriptor, len }).is_err() {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        let Some(pending) = self.pending.get_mut(cookie) else {
            return Start::Rejected(Error::new(ErrorKind::Other));
        };
        // SAFETY: the control block lives at a fixed address in its slot,
        // with its buffer and descriptor, until `complete` takes its result.
        if unsafe { issue(op, &raw mut pending.cb) } == 0 {
            return Start::Accepted;
        }
        let error = std::io::Error::last_os_error();
        self.pending.remove(cookie);
        match error.raw_os_error() {
            Some(libc::EAGAIN) => {
                Start::Rejected(Error::with_os_code(ErrorKind::Busy, libc::EAGAIN))
            }
            // A descriptor type that needs `vfs.aio.enable_unsafe`.
            Some(libc::EOPNOTSUPP) => Start::Declined,
            _ => Start::Rejected(error.into()),
        }
    }

    /// Takes the result of the request in slot `index` whose `EVFILT_AIO`
    /// event names control block `ident`.
    fn complete(&mut self, index: usize, ident: usize) -> Result<Event, Error> {
        let Some((cookie, _)) = self.pending.get_slot(index) else {
            return Err(Error::new(ErrorKind::InvalidData));
        };
        let pending = self.pending.get_mut(cookie).ok_or(Error::new(ErrorKind::Other))?;
        let cb = &raw mut pending.cb;
        if cb.addr() != ident {
            return Err(Error::new(ErrorKind::InvalidData));
        }
        let len = pending.len;
        // SAFETY: the event reports this request done. FreeBSD finds the
        // job by this address, so the control block is read in its slot.
        let status = match unsafe { libc::aio_error(cb) } {
            -1 => Err(std::io::Error::last_os_error()),
            status => Ok(status),
        };
        // SAFETY: as above; called exactly once per request, after which
        // the kernel no longer references the control block.
        let returned = unsafe { libc::aio_return(cb) };
        self.pending.remove(cookie);
        let result = match status {
            Ok(0) => match u32::try_from(returned) {
                Ok(bytes) if bytes <= len => Ok(bytes),
                Ok(_) | Err(_) => Err(Error::new(ErrorKind::InvalidData)),
            },
            Ok(libc::ECANCELED) => return Ok(Event::canceled(cookie)),
            Ok(errno) => Err(std::io::Error::from_raw_os_error(errno).into()),
            Err(error) => Err(error.into()),
        };
        Ok(Event::new(cookie, result))
    }

    /// Takes up to `EVENTS` completions without waiting.
    fn fetch(&self, events: &mut [MaybeUninit<libc::kevent>; EVENTS]) -> std::io::Result<usize> {
        let zero = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        let capacity = libc::c_int::try_from(EVENTS).unwrap_or(libc::c_int::MAX);
        // SAFETY: the kernel writes at most `EVENTS` entries into `events`;
        // the zero timeout keeps this nonblocking.
        let received = unsafe {
            libc::kevent(
                self.kq.as_raw_fd(),
                ptr::null(),
                0,
                events.as_mut_ptr().cast(),
                capacity,
                &raw const zero,
            )
        };
        let count = usize::try_from(received).map_err(|_| std::io::Error::last_os_error())?;
        if count > EVENTS {
            return Err(std::io::Error::from_raw_os_error(libc::EOVERFLOW));
        }
        Ok(count)
    }

    /// The terminal event an `EVFILT_AIO` completion reports.
    fn on_event(&mut self, event: &libc::kevent) -> Result<Event, Error> {
        if event.filter != libc::EVFILT_AIO {
            return Err(Error::new(ErrorKind::InvalidData));
        }
        self.complete(event.udata.addr(), event.ident)
    }

    fn drain(&mut self, out: &mut VecDeque<Event>) -> Result<(), Error> {
        let mut first_error = None;
        let mut events = [const { MaybeUninit::<libc::kevent>::uninit() }; EVENTS];
        loop {
            let count = match self.fetch(&mut events) {
                Ok(count) => count,
                Err(error) if error.raw_os_error() == Some(libc::EINTR) => continue,
                Err(error) => return Err(error.into()),
            };
            for event in events.iter().take(count) {
                // SAFETY: the kernel initialised the first `count` entries.
                match self.on_event(unsafe { event.assume_init_ref() }) {
                    Ok(event) => out.push_back(event),
                    Err(error) => _ = first_error.get_or_insert(error),
                }
            }
            if count < EVENTS {
                return first_error.map_or(Ok(()), Err);
            }
        }
    }
}

/// Submits the control block at `cb`.
///
/// # Safety
///
/// `cb` must point to an initialised control block that stays at its
/// address, with its buffer and descriptor, until its single `aio_return`.
unsafe fn issue(op: Op, cb: *mut libc::aiocb) -> libc::c_int {
    match op {
        // SAFETY: the caller upholds the contract above, for each call.
        Op::Read => unsafe { libc::aio_read(cb) },
        // SAFETY: as above.
        Op::Write => unsafe { libc::aio_write(cb) },
        // SAFETY: as above.
        Op::Sync { data_only: true } => unsafe { libc::aio_fsync(libc::O_DSYNC, cb) },
        // SAFETY: as above.
        Op::Sync { data_only: false } => unsafe { libc::aio_fsync(libc::O_SYNC, cb) },
    }
}

impl DriverTrait for Driver<'_> {
    fn backend(&self) -> Backend {
        BACKEND
    }

    fn supports(&self, kind: SyscallOpKind) -> bool {
        coverage::native(BACKEND, Os::CURRENT).contains(kind)
    }

    fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
        let (target, buf, offset, op) = match *request {
            Request::Read { target, buf, offset: Some(offset) }
            | Request::ReadDirect { target, buf, offset } => (target, Some(buf), offset, Op::Read),
            Request::Write { target, buf, offset: Some(offset) }
            | Request::WriteDirect { target, buf, offset } => {
                (target, Some(buf), offset, Op::Write)
            }
            Request::FsSync { target, data_only } => (target, None, 0, Op::Sync { data_only }),
            #[cfg(feature = "crypto")]
            Request::Crypto(_) => return Start::Declined,
            Request::Read { offset: None, .. }
            | Request::Write { offset: None, .. }
            | Request::Readv { .. }
            | Request::Writev { .. }
            | Request::ReadvDirect { .. }
            | Request::WritevDirect { .. }
            | Request::Recv { .. }
            | Request::Send { .. }
            | Request::SendMsg { .. }
            | Request::RecvMsg { .. }
            | Request::TlsSend { .. }
            | Request::TlsRecv { .. }
            | Request::SendHandles { .. }
            | Request::RecvHandles { .. }
            | Request::SendZeroCopy { .. }
            | Request::SendMsgZeroCopy { .. }
            | Request::Socket { .. }
            | Request::Accept { .. }
            | Request::AcceptMultishot { .. }
            | Request::RecvMultishot { .. }
            | Request::Connect { .. }
            | Request::Bind { .. }
            | Request::Listen { .. }
            | Request::SetOption { .. }
            | Request::Shutdown { .. }
            | Request::WatchVnode { .. }
            | Request::OpenAt { .. }
            | Request::Close { .. }
            | Request::Statx { .. }
            | Request::MkdirAt { .. }
            | Request::UnlinkAt { .. }
            | Request::RenameAt { .. }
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
            | Request::ResolveDns { .. } => return Start::Declined,
        };
        let Some(file) = target.registered else {
            return Start::Declined;
        };
        if !file.secondary.is_registered(BACKEND) {
            return Start::Declined;
        }
        self.submit(cookie, target, buf, offset, op)
    }

    fn cancel(&mut self, cookie: CompletionCookie) {
        let Some(pending) = self.pending.get_mut(cookie) else {
            return;
        };
        let fd = pending.cb.aio_fildes;
        // SAFETY: this is the control block submitted for `cookie`. Whatever
        // `aio_cancel` answers, the kernel posts the request's terminal event
        // (with `ECANCELED` if it was canceled), which `drain` collects.
        unsafe { libc::aio_cancel(fd, &raw mut pending.cb) };
    }

    fn poll(&mut self, out: &mut VecDeque<Event>, _wait: Wait) -> Result<(), Error> {
        self.drain(out)
    }
}

impl Drop for Driver<'_> {
    fn drop(&mut self) {
        // Engine teardown drains every request first. If it could not, the
        // kernel may still write through a control block or buffer.
        if (0..self.pending.capacity()).any(|index| self.pending.get_slot(index).is_some()) {
            self.pending.leak();
        }
    }
}
