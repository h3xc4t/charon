//! Kernel POSIX AIO with kqueue completion (`SIGEV_KEVENT`) on FreeBSD and
//! macOS 26 and later.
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
//! posts its event, with `ECANCELED`. On FreeBSD `aio_return` runs exactly
//! once per event and frees the kernel's job. XNU instead consumes the job
//! while reporting the event and puts its errno and result in the
//! `kevent64` extensions, so this queue is only read through `kevent64`;
//! it is separate from the primary so the primary keeps its `kevent` ABI.
//! XNU before macOS 26 refuses `SIGEV_KEVENT` with `EINVAL` before looking
//! at the descriptor, so a request for descriptor -1 probes support at
//! startup without queuing anything. Positioned writes to an `O_APPEND`
//! descriptor and stream-position transfers are declined to the pool.
//!
//! NetBSD has no `SIGEV_KEVENT`. There each request raises the real-time
//! signal the process claimed with
//! [`ProcessControlBlock::claim_aio_signal`](crate::process::ProcessControlBlock::claim_aio_signal)
//! (`SIGEV_SIGNAL`), whose disposition is `SIG_IGN`. The driver's own
//! kqueue watches that signal with `EVFILT_SIGNAL`, which NetBSD reports
//! even for an ignored signal, and an `EVFILT_USER` trigger that a
//! cancellation fires. Each drain empties that queue, then asks
//! `aio_error` about every request in flight and takes the result of each
//! finished one with `aio_return`. Without a claimed signal the driver
//! does not start.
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
pub(crate) const BACKEND: Backend =
    if cfg!(target_vendor = "apple") { Backend::DarwinPosixAio } else { Backend::BsdKernelAio };

/// `SIGEV_KEVENT`: FreeBSD `sys/signal.h`.
#[cfg(target_os = "freebsd")]
const SIGEV_KEVENT: libc::c_int = libc::SIGEV_KEVENT;
/// `SIGEV_KEVENT`: XNU `bsd/sys/signal.h` (xnu-12377, macOS 26), which the
/// C library crate does not name.
#[cfg(target_vendor = "apple")]
const SIGEV_KEVENT: libc::c_int = 4;

/// The completion records this queue is read with.
#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
type AioEvent = libc::kevent;
#[cfg(target_vendor = "apple")]
type AioEvent = libc::kevent64_s;

/// NetBSD's `SIGRTMIN` and `SIGRTMAX` (`sys/signal.h`).
#[cfg(target_os = "netbsd")]
const REALTIME: core::ops::RangeInclusive<libc::c_int> = 33..=63;

/// The NetBSD signal number of `SIGRTMIN + signal`, if it exists.
#[cfg(target_os = "netbsd")]
pub(crate) fn realtime_number(signal: crate::op::RealtimeSignal) -> Option<libc::c_int> {
    let signo = REALTIME.start().checked_add(libc::c_int::from(signal.offset()))?;
    REALTIME.contains(&signo).then_some(signo)
}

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
    /// The claimed signal each request raises.
    #[cfg(target_os = "netbsd")]
    signal: libc::c_int,
}

impl<'env> Driver<'env> {
    /// Creates the AIO queue and has the primary kqueue `primary` watch it.
    /// On NetBSD, `Unsupported` unless `pcb` holds a claimed signal.
    pub(crate) fn new(
        capacity: usize,
        primary: BorrowedFd<'env>,
        pcb: &crate::process::ProcessControlBlock,
    ) -> Result<Self, Error> {
        if capacity == 0 {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        #[cfg(target_os = "netbsd")]
        let signal = pcb.aio_signal().ok_or(Error::new(ErrorKind::Unsupported))?;
        #[cfg(not(target_os = "netbsd"))]
        let _: &crate::process::ProcessControlBlock = pcb;
        let kq = kqueue()?;
        #[cfg(target_vendor = "apple")]
        probe(kq.as_fd())?;
        #[cfg(target_os = "netbsd")]
        watch_completions(kq.as_fd(), signal)?;
        let watch = KEvent::new(
            EventFilter::Read(kq.as_raw_fd()),
            EventFlags::ADD,
            ptr::without_provenance_mut(WATCH),
        );
        // SAFETY: the watched queue stays open while the primary exists:
        // closing it on drop removes the registration.
        unsafe { kevent::<_, &mut [KEvent; 0]>(primary, &[watch], &mut [], None) }?;
        Ok(Self {
            kq,
            _primary: primary,
            pending: BySlot::new(capacity)?,
            #[cfg(target_os = "netbsd")]
            signal,
        })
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
        #[cfg(not(target_os = "netbsd"))]
        {
            cb.aio_sigevent.sigev_notify = SIGEV_KEVENT;
            cb.aio_sigevent.sigev_signo = self.kq.as_raw_fd();
        }
        #[cfg(target_os = "netbsd")]
        {
            cb.aio_sigevent.sigev_notify = libc::SIGEV_SIGNAL;
            cb.aio_sigevent.sigev_signo = self.signal;
        }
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
    /// event names control block `ident`. `reported` is the errno and
    /// result the event carries, where the kernel reports them (XNU).
    fn complete(
        &mut self,
        index: usize,
        ident: u64,
        reported: Option<(u64, u64)>,
    ) -> Result<Event, Error> {
        let Some((cookie, _)) = self.pending.get_slot(index) else {
            return Err(Error::new(ErrorKind::InvalidData));
        };
        let pending = self.pending.get_mut(cookie).ok_or(Error::new(ErrorKind::Other))?;
        let cb = &raw mut pending.cb;
        if u64::try_from(cb.addr()).ok() != Some(ident) {
            return Err(Error::new(ErrorKind::InvalidData));
        }
        let len = pending.len;
        let (status, bytes) = match reported {
            // XNU widens the `int` errno and `user_ssize_t` result into the
            // extensions.
            Some((errno, returned)) => (
                i32::try_from(errno).map_err(|_| Error::new(ErrorKind::InvalidData)),
                u32::try_from(returned).ok(),
            ),
            // SAFETY: the event reports this request done; FreeBSD finds the
            // job by the control block's address, so it is read in its slot.
            #[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
            None => unsafe { take_result(cb) },
            #[cfg(target_vendor = "apple")]
            None => (Err(Error::new(ErrorKind::InvalidData)), None),
        };
        self.pending.remove(cookie);
        let result = match status {
            Ok(0) => match bytes {
                Some(bytes) if bytes <= len => Ok(bytes),
                Some(_) | None => Err(Error::new(ErrorKind::InvalidData)),
            },
            Ok(libc::ECANCELED) => return Ok(Event::canceled(cookie)),
            Ok(errno) => Err(std::io::Error::from_raw_os_error(errno).into()),
            Err(error) => Err(error),
        };
        Ok(Event::new(cookie, result))
    }

    /// Takes up to `EVENTS` completions without waiting.
    fn fetch(&self, events: &mut [MaybeUninit<AioEvent>; EVENTS]) -> std::io::Result<usize> {
        let zero = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        #[cfg(not(target_os = "netbsd"))]
        let capacity = libc::c_int::try_from(EVENTS).unwrap_or(libc::c_int::MAX);
        // SAFETY: the kernel writes at most `EVENTS` entries into `events`;
        // the zero timeout keeps this nonblocking.
        #[cfg(target_os = "freebsd")]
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
        // SAFETY: as above; NetBSD counts records in `size_t`.
        #[cfg(target_os = "netbsd")]
        let received = unsafe {
            libc::kevent(
                self.kq.as_raw_fd(),
                ptr::null(),
                0,
                events.as_mut_ptr().cast(),
                EVENTS,
                &raw const zero,
            )
        };
        // SAFETY: as above, with no flags.
        #[cfg(target_vendor = "apple")]
        let received = unsafe {
            libc::kevent64(
                self.kq.as_raw_fd(),
                ptr::null(),
                0,
                events.as_mut_ptr().cast(),
                capacity,
                0,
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
    #[cfg(not(target_os = "netbsd"))]
    fn on_event(&mut self, event: &AioEvent) -> Result<Event, Error> {
        if event.filter != libc::EVFILT_AIO {
            return Err(Error::new(ErrorKind::InvalidData));
        }
        #[cfg(target_os = "freebsd")]
        let (index, ident, reported) = (
            event.udata.addr(),
            u64::try_from(event.ident).map_err(|_| Error::new(ErrorKind::InvalidData))?,
            None,
        );
        #[cfg(target_vendor = "apple")]
        let (index, ident, reported) = (
            usize::try_from(event.udata).map_err(|_| Error::new(ErrorKind::InvalidData))?,
            event.ident,
            Some((event.ext[0], event.ext[1])),
        );
        self.complete(index, ident, reported)
    }

    #[cfg(not(target_os = "netbsd"))]
    fn drain(&mut self, out: &mut VecDeque<Event>) -> Result<(), Error> {
        let mut first_error = None;
        let mut events = [const { MaybeUninit::<AioEvent>::uninit() }; EVENTS];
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

    /// Empties the signal and trigger queue, then completes every request
    /// `aio_error` no longer reports in progress. A completion after the
    /// scan raises the signal again, so it wakes a later drain.
    #[cfg(target_os = "netbsd")]
    fn drain(&mut self, out: &mut VecDeque<Event>) -> Result<(), Error> {
        let mut events = [const { MaybeUninit::<AioEvent>::uninit() }; EVENTS];
        loop {
            match self.fetch(&mut events) {
                Ok(count) if count < EVENTS => break,
                Ok(_) => {}
                Err(error) if error.raw_os_error() == Some(libc::EINTR) => {}
                Err(error) => return Err(error.into()),
            }
        }
        let mut first_error = None;
        for index in 0..self.pending.capacity() {
            let Some((_, pending)) = self.pending.get_slot(index) else {
                continue;
            };
            // SAFETY: the control block was submitted and stays in its slot
            // until its result is taken below.
            if unsafe { libc::aio_error(&raw const pending.cb) } == libc::EINPROGRESS {
                continue;
            }
            let ident = u64::try_from((&raw const pending.cb).addr()).unwrap_or(u64::MAX);
            match self.complete(index, ident, None) {
                Ok(event) => out.push_back(event),
                Err(error) => _ = first_error.get_or_insert(error),
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

/// Watches `signal` and the cancellation trigger on the driver's queue.
#[cfg(target_os = "netbsd")]
fn watch_completions(kq: BorrowedFd<'_>, signal: libc::c_int) -> Result<(), Error> {
    let ident = usize::try_from(signal).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    let changes = [
        kevent_change(ident, libc::EVFILT_SIGNAL, libc::EV_ADD | libc::EV_CLEAR, 0),
        kevent_change(0, libc::EVFILT_USER, libc::EV_ADD | libc::EV_CLEAR, 0),
    ];
    submit_changes(kq, &changes)
}

/// One kqueue change record.
#[cfg(target_os = "netbsd")]
const fn kevent_change(ident: usize, filter: u32, flags: u32, note: u32) -> libc::kevent {
    libc::kevent { ident, filter, flags, fflags: note, data: 0, udata: ptr::null_mut() }
}

/// Applies `changes` to `kq` without collecting events.
#[cfg(target_os = "netbsd")]
fn submit_changes(kq: BorrowedFd<'_>, changes: &[libc::kevent]) -> Result<(), Error> {
    let count = libc::size_t::try_from(changes.len()).unwrap_or(0);
    // SAFETY: `changes` holds `count` initialised records; no event buffer
    // is passed, so the kernel writes nothing.
    let rc = unsafe {
        libc::kevent(kq.as_raw_fd(), changes.as_ptr(), count, ptr::null_mut(), 0, ptr::null())
    };
    if rc < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// Reads a FreeBSD or NetBSD request's status and result, consuming the job.
///
/// # Safety
///
/// `cb` must be the address of a control block whose request has posted its
/// terminal event and whose result has not been taken yet.
#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
unsafe fn take_result(cb: *mut libc::aiocb) -> (Result<i32, Error>, Option<u32>) {
    // SAFETY: the caller upholds the contract above.
    let status = match unsafe { libc::aio_error(cb) } {
        -1 => Err(std::io::Error::last_os_error().into()),
        status => Ok(status),
    };
    // SAFETY: as above; called exactly once per request, after which the
    // kernel no longer references the control block.
    let returned = unsafe { libc::aio_return(cb) };
    (status, u32::try_from(returned).ok())
}

/// Whether XNU binds AIO completions to a kqueue: macOS 26 checks the
/// sigevent before the descriptor and answers `EBADF` for descriptor -1;
/// earlier releases refuse `SIGEV_KEVENT` with `EINVAL`. Nothing is queued
/// either way.
#[cfg(target_vendor = "apple")]
fn probe(kq: BorrowedFd<'_>) -> Result<(), Error> {
    // SAFETY: all zero bytes are the empty `aiocb`.
    let mut request: Box<(libc::aiocb, u8)> =
        crate::fallible::boxed((unsafe { core::mem::zeroed() }, 0))?;
    let (cb, byte) = &mut *request;
    cb.aio_fildes = -1;
    // XNU rejects a null buffer before checking the descriptor, even at length zero.
    cb.aio_buf = (&raw mut *byte).cast();
    cb.aio_sigevent.sigev_notify = SIGEV_KEVENT;
    cb.aio_sigevent.sigev_signo = kq.as_raw_fd();
    // SAFETY: the request owns the control block and buffer at stable
    // addresses. Both are leaked below if the kernel unexpectedly queues it.
    if unsafe { libc::aio_read(&raw mut *cb) } == 0 {
        let _queued = core::mem::ManuallyDrop::new(request);
        return Err(Error::new(ErrorKind::Other));
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::EBADF) => Ok(()),
        Some(libc::EINVAL) => Err(Error::new(ErrorKind::Unsupported)),
        _ => Err(std::io::Error::last_os_error().into()),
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
            #[cfg(target_os = "freebsd")]
            Request::TlsSend { .. } | Request::TlsRecv { .. } => return Start::Declined,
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
            | Request::SendHandles { .. }
            | Request::RecvHandles { .. }
            | Request::SendZeroCopy { .. }
            | Request::SendMsgZeroCopy { .. }
            | Request::Socket { .. }
            | Request::Accept { .. }
            | Request::AcceptMultishot { .. }
            | Request::RecvMultishot { .. }
            | Request::ReadMultishot { .. }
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
            | Request::Truncate { .. }
            | Request::SymlinkAt { .. }
            | Request::LinkAt { .. }
            | Request::FileAdvise { .. }
            | Request::SyncFileRange { .. }
            | Request::GetXattr { .. }
            | Request::SetXattr { .. }
            | Request::FGetXattr { .. }
            | Request::FSetXattr { .. }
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
            | Request::Pipe { .. }
            | Request::WaitChild { .. }
            | Request::FutexWait { .. }
            | Request::FutexWake { .. }
            | Request::PipeConnect { .. }
            | Request::PipeDisconnect { .. }
            | Request::LockFile { .. }
            | Request::UnlockFile { .. }
            | Request::SerialControl { .. }
            | Request::I2cControl { .. }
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

    #[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
    fn cancel(&mut self, cookie: CompletionCookie) {
        let Some(pending) = self.pending.get_mut(cookie) else {
            return;
        };
        let fd = pending.cb.aio_fildes;
        // SAFETY: this is the control block submitted for `cookie`.
        // The driver retains it and the buffer until drain confirms completion.
        unsafe { libc::aio_cancel(fd, &raw mut pending.cb) };
        // A canceled NetBSD request need not raise the signal, so trigger a
        // drain. Should the trigger fail, the next signal drains it.
        #[cfg(target_os = "netbsd")]
        {
            _ = submit_changes(
                self.kq.as_fd(),
                &[kevent_change(0, libc::EVFILT_USER, 0, libc::NOTE_TRIGGER)],
            );
        }
    }

    #[cfg(target_vendor = "apple")]
    fn cancel(&mut self, _cookie: CompletionCookie) {
        // XNU can return AIO_CANCELED without posting EVFILT_AIO. Let the
        // request finish so its event releases the slot and buffer.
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
