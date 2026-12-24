//! Kernel POSIX AIO with kqueue completion (`SIGEV_KEVENT`) on FreeBSD and
//! macOS 26 and later, and `SIGEV_SIGNAL` + `EVFILT_SIGNAL` on NetBSD and
//! macOS before 26.
//!
//! A registered secondary for explicitly-offset reads and writes (including
//! `ReadvDirect` and `WritevDirect` where `aio_readv` and `aio_writev` are
//! present) and for `fsync` on registered regular files. Every `SIGEV_KEVENT`
//! request names this driver's own kqueue in `sigev_notify_kqueue` and its
//! engine slot in `sigev_value`; the kernel adds a one-shot `EVFILT_AIO`
//! registration whose identifier is the `aiocb`. The primary kqueue watches
//! this queue with a level `EVFILT_READ`, so a completion wakes the engine,
//! which drains the queue through [`DriverTrait::poll`].
//!
//! The `aiocb`, its `iovec` array (for vectored transfers), its buffers and
//! its descriptor stay in the slot until the terminal event, including after
//! `aio_cancel`: a canceled request still posts its event, with `ECANCELED`.
//! On FreeBSD `aio_return` runs exactly once per event and frees the kernel's
//! job. XNU with `SIGEV_KEVENT` instead consumes the job while reporting the
//! event and puts its errno and result in the `kevent64` extensions, so that
//! queue is only read through `kevent64`; it is separate from the primary so
//! the primary keeps its `kevent` ABI. XNU before macOS 26 refuses
//! `SIGEV_KEVENT` with `EINVAL` before looking at the descriptor, so a
//! request for descriptor -1 probes support at startup without queuing
//! anything. Positioned writes to an `O_APPEND` descriptor and
//! stream-position transfers are declined to the pool.
//!
//! NetBSD has no `SIGEV_KEVENT`, and macOS before 26 refuses it. There each
//! request raises the signal the process claimed with
//! [`ProcessControlBlock::claim_aio_signal`](crate::process::ProcessControlBlock::claim_aio_signal)
//! (`SIGEV_SIGNAL`), whose disposition is `SIG_IGN`. The driver's own
//! kqueue watches that signal with `EVFILT_SIGNAL`, which both NetBSD and
//! XNU report even for an ignored signal, and an `EVFILT_USER` trigger that a
//! cancellation fires. Each drain empties that queue, then asks `aio_error`
//! about every request in flight and takes the result of each finished one
//! with `aio_return`. Without a claimed signal the driver does not start
//! where `SIGEV_KEVENT` is unavailable.
#![allow(unsafe_code, reason = "POSIX AIO, dlsym and kevent system calls")]

use alloc::collections::VecDeque;
use core::mem::MaybeUninit;
use core::ptr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

use rustix::event::kqueue::{Event as KEvent, EventFilter, EventFlags, kevent, kqueue};

use super::secondary::RegistrationNamespace;
use super::{
    Driver as DriverTrait, Event, HeldDescriptor, RawBuf, RawBufs, Request, Start, Target, Wait,
};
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

/// Signature of `aio_readv` and `aio_writev` on FreeBSD and macOS 26+.
#[cfg(not(target_os = "netbsd"))]
type AioVectoredFn = unsafe extern "C" fn(*mut libc::aiocb) -> libc::c_int;

/// Probed vectored AIO entry points and the effective segment cap.
#[cfg(not(target_os = "netbsd"))]
#[derive(Clone, Copy)]
struct Vectored {
    readv: AioVectoredFn,
    writev: AioVectoredFn,
    max_iov: usize,
}

#[cfg(not(target_os = "netbsd"))]
impl core::fmt::Debug for Vectored {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Vectored").field("max_iov", &self.max_iov).finish_non_exhaustive()
    }
}

/// How macOS reports AIO completions on this kernel.
#[cfg(target_vendor = "apple")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Notify {
    /// macOS 26+: `SIGEV_KEVENT` -> `EVFILT_AIO` read with `kevent64`.
    Kevent,
    /// macOS before 26: `SIGEV_SIGNAL` -> `EVFILT_SIGNAL` + `EVFILT_USER`
    /// read with `kevent`, reaped via `aio_error` + `aio_return`.
    Signal(libc::c_int),
}

/// The completion records the `SIGEV_KEVENT` queue is read with.
#[cfg(target_os = "freebsd")]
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
    #[cfg(not(target_os = "netbsd"))]
    Readv,
    #[cfg(not(target_os = "netbsd"))]
    Writev,
    Sync {
        data_only: bool,
    },
}

/// Buffer payload carried by a submission.
#[derive(Clone, Copy)]
enum Payload<'a> {
    None,
    Scalar(RawBuf),
    #[cfg_attr(
        target_os = "netbsd",
        expect(dead_code, reason = "NetBSD has no aio_readv/aio_writev")
    )]
    Vectored(&'a RawBufs),
}

/// One request: the control block (and any `iovec` table) the kernel
/// references until its terminal event.
struct Pending {
    cb: libc::aiocb,
    #[cfg(not(target_os = "netbsd"))]
    iovs: [libc::iovec; crate::op::MAX_IOV],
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
    /// Probed `aio_readv`/`aio_writev` entry points, where available.
    #[cfg(not(target_os = "netbsd"))]
    vectored: Option<Vectored>,
    /// The claimed signal each request raises on NetBSD.
    #[cfg(target_os = "netbsd")]
    signal: libc::c_int,
    /// Notification path selected at startup on macOS.
    #[cfg(target_vendor = "apple")]
    notify: Notify,
}

impl<'env> Driver<'env> {
    /// Creates the AIO queue and has the primary kqueue `primary` watch it.
    /// On NetBSD (and on macOS before 26), `Unsupported` unless `pcb` holds
    /// a claimed signal.
    pub(crate) fn new(
        capacity: usize,
        primary: BorrowedFd<'env>,
        pcb: &crate::process::ProcessControlBlock,
    ) -> Result<Self, Error> {
        if capacity == 0 {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        #[cfg(target_os = "freebsd")]
        let _: &crate::process::ProcessControlBlock = pcb;
        #[cfg(target_os = "netbsd")]
        let signal = pcb.aio_signal().ok_or(Error::new(ErrorKind::Unsupported))?;
        let kq = kqueue()?;
        #[cfg(target_vendor = "apple")]
        let notify = select_apple_notify(kq.as_fd(), pcb)?;
        #[cfg(target_os = "netbsd")]
        watch_completions(kq.as_fd(), signal)?;
        #[cfg(target_os = "freebsd")]
        let vectored = probe_vectored(kq.as_fd(), None);
        #[cfg(target_vendor = "apple")]
        let vectored = probe_vectored(kq.as_fd(), Some(notify));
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
            #[cfg(not(target_os = "netbsd"))]
            vectored,
            #[cfg(target_os = "netbsd")]
            signal,
            #[cfg(target_vendor = "apple")]
            notify,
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
        payload: Payload<'_>,
        offset: u64,
        op: Op,
    ) -> Start {
        let Ok(offset) = libc::off_t::try_from(offset) else {
            return Start::Rejected(Error::new(ErrorKind::InvalidInput));
        };
        if is_write(op) {
            match rustix::fs::fcntl_getfl(target.descriptor) {
                Ok(flags) if flags.contains(rustix::fs::OFlags::APPEND) => return Start::Declined,
                Ok(_) => {}
                Err(error) => return Start::Rejected(error.into()),
            }
        }
        #[cfg(not(target_os = "netbsd"))]
        if let Payload::Vectored(bufs) = payload {
            let Some(vectored) = self.vectored else {
                return Start::Declined;
            };
            if bufs.count() > vectored.max_iov {
                return Start::Declined;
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
        #[cfg(not(target_os = "netbsd"))]
        let mut iovs = [libc::iovec { iov_base: ptr::null_mut(), iov_len: 0 }; crate::op::MAX_IOV];
        let (len, is_vectored) = match payload {
            Payload::None => (0, false),
            Payload::Scalar(buf) => {
                cb.aio_buf = buf.ptr.as_ptr().cast();
                cb.aio_nbytes = usize_from(buf.len);
                (buf.len, false)
            }
            #[cfg(not(target_os = "netbsd"))]
            Payload::Vectored(bufs) => {
                for (slot, seg) in iovs.iter_mut().zip(bufs.iter()) {
                    slot.iov_base = seg.ptr.as_ptr().cast();
                    slot.iov_len = usize_from(seg.len);
                }
                // `aio_iovcnt` aliases `aio_nbytes` on FreeBSD and macOS.
                cb.aio_nbytes = bufs.count();
                (bufs.total_bytes(), true)
            }
            #[cfg(target_os = "netbsd")]
            Payload::Vectored(_) => return Start::Declined,
        };
        self.set_sigevent(&mut cb, cookie);
        let entry = Pending {
            cb,
            #[cfg(not(target_os = "netbsd"))]
            iovs,
            _descriptor: descriptor,
            len,
        };
        if self.pending.insert(cookie, entry).is_err() {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        let Some(pending) = self.pending.get_mut(cookie) else {
            return Start::Rejected(Error::new(ErrorKind::Other));
        };
        #[cfg(not(target_os = "netbsd"))]
        if is_vectored {
            // Point `aio_iov` (`aio_buf`) into `pending.iovs` only after
            // `Pending` rests at its fixed slot address.
            pending.cb.aio_buf = pending.iovs.as_mut_ptr().cast();
        }
        #[cfg(target_os = "netbsd")]
        let _ = is_vectored;
        // SAFETY: the control block (and `iovs` for vectored transfers) lives
        // at a fixed address in its slot, with its buffers and descriptor,
        // until `complete` takes its result.
        let rc = unsafe {
            #[cfg(not(target_os = "netbsd"))]
            {
                issue(op, &raw mut pending.cb, self.vectored)
            }
            #[cfg(target_os = "netbsd")]
            {
                issue(op, &raw mut pending.cb)
            }
        };
        if rc == 0 {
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

    #[cfg_attr(
        target_os = "netbsd",
        expect(clippy::missing_const_for_fn, reason = "uses as_raw_fd on FreeBSD and macOS")
    )]
    fn set_sigevent(&self, cb: &mut libc::aiocb, cookie: CompletionCookie) {
        #[cfg(target_os = "freebsd")]
        {
            cb.aio_sigevent.sigev_notify = SIGEV_KEVENT;
            cb.aio_sigevent.sigev_signo = self.kq.as_raw_fd();
        }
        #[cfg(target_os = "netbsd")]
        {
            cb.aio_sigevent.sigev_notify = libc::SIGEV_SIGNAL;
            cb.aio_sigevent.sigev_signo = self.signal;
        }
        #[cfg(target_vendor = "apple")]
        match self.notify {
            Notify::Kevent => {
                cb.aio_sigevent.sigev_notify = SIGEV_KEVENT;
                cb.aio_sigevent.sigev_signo = self.kq.as_raw_fd();
            }
            Notify::Signal(signal) => {
                cb.aio_sigevent.sigev_notify = libc::SIGEV_SIGNAL;
                cb.aio_sigevent.sigev_signo = signal;
            }
        }
        cb.aio_sigevent.sigev_value = libc::sigval {
            sival_ptr: ptr::without_provenance_mut(usize_from(cookie.slot().value())),
        };
    }

    /// Takes the result of the request in slot `index` whose event names
    /// control block `ident`. `reported` is the errno and result the event
    /// carries, where the kernel reports them (XNU `SIGEV_KEVENT`).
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
            // XNU `SIGEV_KEVENT` widens the `int` errno and `user_ssize_t`
            // result into the `kevent64` extensions.
            Some((errno, returned)) => (
                i32::try_from(errno).map_err(|_| Error::new(ErrorKind::InvalidData)),
                u32::try_from(returned).ok(),
            ),
            // SAFETY: the request is done (reported by FreeBSD `EVFILT_AIO`
            // or `aio_error != EINPROGRESS` on NetBSD / macOS `SIGEV_SIGNAL`);
            // the kernel finds the job by `cb`'s fixed slot address.
            None => unsafe { take_result(cb) },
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

    /// Takes up to `EVENTS` `EVFILT_AIO` completions without waiting.
    #[cfg(not(target_os = "netbsd"))]
    fn fetch_aio(&self, events: &mut [MaybeUninit<AioEvent>; EVENTS]) -> std::io::Result<usize> {
        let zero = libc::timespec { tv_sec: 0, tv_nsec: 0 };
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

    /// Takes up to `EVENTS` signal/user wakeups without waiting.
    #[cfg(any(target_os = "netbsd", target_vendor = "apple"))]
    fn fetch_signal(
        &self,
        events: &mut [MaybeUninit<libc::kevent>; EVENTS],
    ) -> std::io::Result<usize> {
        let zero = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: the kernel writes at most `EVENTS` entries into `events`;
        // the zero timeout keeps this nonblocking.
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
        // SAFETY: as above; macOS counts records in `c_int`.
        #[cfg(target_vendor = "apple")]
        let received = unsafe {
            let capacity = libc::c_int::try_from(EVENTS).unwrap_or(libc::c_int::MAX);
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
    fn drain_kevent(&mut self, out: &mut VecDeque<Event>) -> Result<(), Error> {
        let mut first_error = None;
        let mut events = [const { MaybeUninit::<AioEvent>::uninit() }; EVENTS];
        loop {
            let count = match self.fetch_aio(&mut events) {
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
    #[cfg(any(target_os = "netbsd", target_vendor = "apple"))]
    fn drain_signal(&mut self, out: &mut VecDeque<Event>) -> Result<(), Error> {
        let mut events = [const { MaybeUninit::<libc::kevent>::uninit() }; EVENTS];
        loop {
            match self.fetch_signal(&mut events) {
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

    fn drain(&mut self, out: &mut VecDeque<Event>) -> Result<(), Error> {
        #[cfg(target_os = "freebsd")]
        return self.drain_kevent(out);
        #[cfg(target_os = "netbsd")]
        return self.drain_signal(out);
        #[cfg(target_vendor = "apple")]
        match self.notify {
            Notify::Kevent => self.drain_kevent(out),
            Notify::Signal(_) => self.drain_signal(out),
        }
    }
}

const fn is_write(op: Op) -> bool {
    match op {
        Op::Write => true,
        #[cfg(not(target_os = "netbsd"))]
        Op::Writev => true,
        Op::Read | Op::Sync { .. } => false,
        #[cfg(not(target_os = "netbsd"))]
        Op::Readv => false,
    }
}

/// Picks macOS completion notification: `SIGEV_KEVENT` on macOS 26+, or the
/// claimed `SIGEV_SIGNAL` fallback where `SIGEV_KEVENT` is unsupported.
#[cfg(target_vendor = "apple")]
fn select_apple_notify(
    kq: BorrowedFd<'_>,
    pcb: &crate::process::ProcessControlBlock,
) -> Result<Notify, Error> {
    #[cfg(all(test, not(miri)))]
    let forced = pcb.aio_signal_forced();
    #[cfg(not(all(test, not(miri))))]
    let forced = false;
    if !forced {
        match probe(kq) {
            Ok(()) => return Ok(Notify::Kevent),
            Err(error) if error.kind() == ErrorKind::Unsupported => {}
            Err(error) => return Err(error),
        }
    }
    let signal = pcb.aio_signal().ok_or(Error::new(ErrorKind::Unsupported))?;
    watch_completions(kq, signal)?;
    Ok(Notify::Signal(signal))
}

/// Watches `signal` and the cancellation trigger on the driver's queue.
#[cfg(any(target_os = "netbsd", target_vendor = "apple"))]
fn watch_completions(kq: BorrowedFd<'_>, signal: libc::c_int) -> Result<(), Error> {
    let ident = usize::try_from(signal).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    let changes = [
        kevent_change(ident, libc::EVFILT_SIGNAL, libc::EV_ADD | libc::EV_CLEAR, 0),
        kevent_change(0, libc::EVFILT_USER, libc::EV_ADD | libc::EV_CLEAR, 0),
    ];
    submit_changes(kq, &changes)
}

/// One kqueue change record on NetBSD.
#[cfg(target_os = "netbsd")]
const fn kevent_change(ident: usize, filter: u32, flags: u32, note: u32) -> libc::kevent {
    libc::kevent { ident, filter, flags, fflags: note, data: 0, udata: ptr::null_mut() }
}

/// One kqueue change record on macOS.
#[cfg(target_vendor = "apple")]
const fn kevent_change(ident: usize, filter: i16, flags: u16, note: u32) -> libc::kevent {
    libc::kevent { ident, filter, flags, fflags: note, data: 0, udata: ptr::null_mut() }
}

/// Applies `changes` to `kq` without collecting events.
#[cfg(any(target_os = "netbsd", target_vendor = "apple"))]
fn submit_changes(kq: BorrowedFd<'_>, changes: &[libc::kevent]) -> Result<(), Error> {
    #[cfg(target_os = "netbsd")]
    let count =
        libc::size_t::try_from(changes.len()).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    #[cfg(target_vendor = "apple")]
    let count =
        libc::c_int::try_from(changes.len()).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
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

/// Reads a finished request's status and result, consuming the kernel job.
///
/// # Safety
///
/// `cb` must be the address of a control block whose request has finished
/// and whose result has not been taken yet.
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

/// Probes `aio_readv` and `aio_writev` by symbol lookup and a descriptor -1
/// call using the driver's notification mode. Returns `None` if either symbol
/// is absent or the kernel does not answer `EBADF`.
#[cfg(not(target_os = "netbsd"))]
fn probe_vectored(kq: BorrowedFd<'_>, notify: Option<NotifyProbe>) -> Option<Vectored> {
    // SAFETY: `RTLD_DEFAULT` and the NUL-terminated symbol name are valid.
    let readv_ptr = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"aio_readv".as_ptr()) };
    // SAFETY: as above.
    let writev_ptr = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"aio_writev".as_ptr()) };
    if readv_ptr.is_null() || writev_ptr.is_null() {
        return None;
    }
    // SAFETY: `aio_readv` and `aio_writev` on FreeBSD and macOS take
    // `*mut libc::aiocb` and return `libc::c_int`.
    let readv: AioVectoredFn = unsafe { core::mem::transmute(readv_ptr) };
    // SAFETY: as above.
    let writev: AioVectoredFn = unsafe { core::mem::transmute(writev_ptr) };
    // SAFETY: `_SC_IOV_MAX` is a valid `sysconf` key.
    let sys_max = unsafe { libc::sysconf(libc::_SC_IOV_MAX) };
    let max_iov =
        usize::try_from(sys_max).ok().filter(|&n| n > 0).unwrap_or(16).min(crate::op::MAX_IOV);
    if !probe_vectored_fn(readv, kq, notify) || !probe_vectored_fn(writev, kq, notify) {
        return None;
    }
    Some(Vectored { readv, writev, max_iov })
}

#[cfg(target_os = "freebsd")]
type NotifyProbe = ();
#[cfg(target_vendor = "apple")]
type NotifyProbe = Notify;

#[cfg(not(target_os = "netbsd"))]
fn probe_vectored_fn(func: AioVectoredFn, kq: BorrowedFd<'_>, notify: Option<NotifyProbe>) -> bool {
    // SAFETY: all zero bytes are the empty `aiocb` and `iovec`.
    let Ok(mut request): Result<Box<(libc::aiocb, libc::iovec, u8)>, _> =
        crate::fallible::boxed(unsafe { core::mem::zeroed() })
    else {
        return false;
    };
    let (cb, iov, byte) = &mut *request;
    iov.iov_base = (&raw mut *byte).cast();
    iov.iov_len = 1;
    cb.aio_fildes = -1;
    cb.aio_buf = (&raw mut *iov).cast();
    cb.aio_nbytes = 1;
    #[cfg(target_os = "freebsd")]
    {
        let _ = notify;
        cb.aio_sigevent.sigev_notify = SIGEV_KEVENT;
        cb.aio_sigevent.sigev_signo = kq.as_raw_fd();
    }
    #[cfg(target_vendor = "apple")]
    match notify {
        Some(Notify::Signal(signal)) => {
            cb.aio_sigevent.sigev_notify = libc::SIGEV_SIGNAL;
            cb.aio_sigevent.sigev_signo = signal;
        }
        Some(Notify::Kevent) | None => {
            cb.aio_sigevent.sigev_notify = SIGEV_KEVENT;
            cb.aio_sigevent.sigev_signo = kq.as_raw_fd();
        }
    }
    // SAFETY: `request` owns the control block, `iovec` and byte at stable
    // heap addresses; all are leaked if the kernel unexpectedly queues it.
    if unsafe { func(&raw mut *cb) } == 0 {
        let _queued = core::mem::ManuallyDrop::new(request);
        return false;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EBADF)
}

/// Submits the control block at `cb`.
///
/// # Safety
///
/// `cb` must point to an initialised control block that stays at its
/// address, with its `iovec` table (for vectored ops), buffers and
/// descriptor, until its terminal completion.
#[cfg(not(target_os = "netbsd"))]
unsafe fn issue(op: Op, cb: *mut libc::aiocb, vectored: Option<Vectored>) -> libc::c_int {
    match op {
        // SAFETY: the caller upholds the contract above, for each call.
        Op::Read => unsafe { libc::aio_read(cb) },
        // SAFETY: as above.
        Op::Write => unsafe { libc::aio_write(cb) },
        // SAFETY: as above; `vectored` was checked before submission.
        Op::Readv => vectored.map_or(-1, |v| unsafe { (v.readv)(cb) }),
        // SAFETY: as above.
        Op::Writev => vectored.map_or(-1, |v| unsafe { (v.writev)(cb) }),
        // SAFETY: as above.
        Op::Sync { data_only: true } => unsafe { libc::aio_fsync(libc::O_DSYNC, cb) },
        // SAFETY: as above.
        Op::Sync { data_only: false } => unsafe { libc::aio_fsync(libc::O_SYNC, cb) },
    }
}

/// Submits the control block at `cb` on NetBSD.
///
/// # Safety
///
/// `cb` must point to an initialised control block that stays at its
/// address, with its buffer and descriptor, until its single `aio_return`.
#[cfg(target_os = "netbsd")]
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
        if matches!(kind, SyscallOpKind::ReadvDirect | SyscallOpKind::WritevDirect) {
            #[cfg(target_os = "netbsd")]
            return false;
            #[cfg(not(target_os = "netbsd"))]
            return self.vectored.is_some();
        }
        coverage::native(BACKEND, Os::CURRENT).contains(kind)
    }

    #[expect(clippy::too_many_lines, reason = "one match arm per Request variant")]
    fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
        let (target, payload, offset, op) = match *request {
            Request::Read { target, buf, offset: Some(offset) }
            | Request::ReadDirect { target, buf, offset } => {
                (target, Payload::Scalar(buf), offset, Op::Read)
            }
            Request::Write { target, buf, offset: Some(offset) }
            | Request::WriteDirect { target, buf, offset } => {
                (target, Payload::Scalar(buf), offset, Op::Write)
            }
            #[cfg(not(target_os = "netbsd"))]
            Request::ReadvDirect { target, ref bufs, offset } => {
                (target, Payload::Vectored(bufs), offset, Op::Readv)
            }
            #[cfg(not(target_os = "netbsd"))]
            Request::WritevDirect { target, ref bufs, offset } => {
                (target, Payload::Vectored(bufs), offset, Op::Writev)
            }
            #[cfg(target_os = "netbsd")]
            Request::ReadvDirect { .. } | Request::WritevDirect { .. } => return Start::Declined,
            Request::FsSync { target, data_only } => {
                (target, Payload::None, 0, Op::Sync { data_only })
            }
            #[cfg(feature = "crypto")]
            Request::Crypto(_) => return Start::Declined,
            #[cfg(feature = "compression")]
            Request::Compression(_) => return Start::Declined,
            #[cfg(feature = "checksum")]
            Request::Checksum(_) => return Start::Declined,
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Request::Transform(_) => return Start::Declined,
            #[cfg(target_os = "freebsd")]
            Request::TlsSend { .. } | Request::TlsRecv { .. } => return Start::Declined,
            Request::Read { offset: None, .. }
            | Request::Write { offset: None, .. }
            | Request::Readv { .. }
            | Request::Writev { .. }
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
            | Request::PollReady { .. }
            | Request::FenceWait { .. }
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
            | Request::Spawn { .. }
            | Request::FutexWait { .. }
            | Request::FutexWake { .. }
            | Request::PipeConnect { .. }
            | Request::PipeDisconnect { .. }
            | Request::LockFile { .. }
            | Request::UnlockFile { .. }
            | Request::SerialControl { .. }
            | Request::SerialDrain { .. }
            | Request::SerialWait { .. }
            | Request::I2cControl { .. }
            | Request::ResolveDns { .. } => return Start::Declined,
        };
        let Some(file) = target.registered else {
            return Start::Declined;
        };
        if !file.secondary.is_registered(BACKEND) {
            return Start::Declined;
        }
        self.submit(cookie, target, payload, offset, op)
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
    fn cancel(&mut self, cookie: CompletionCookie) {
        // Under `SIGEV_KEVENT`, XNU can return `AIO_CANCELED` without posting
        // `EVFILT_AIO`: let the request finish so its event releases the slot.
        if self.notify == Notify::Kevent {
            return;
        }
        let Some(pending) = self.pending.get_mut(cookie) else {
            return;
        };
        let fd = pending.cb.aio_fildes;
        // SAFETY: this is the control block submitted for `cookie`.
        // The driver retains it and the buffer until drain confirms completion.
        unsafe { libc::aio_cancel(fd, &raw mut pending.cb) };
        // A canceled request may not raise the signal; trigger `EVFILT_USER`
        // so the next drain reaps it via `aio_error` + `aio_return`.
        _ = submit_changes(
            self.kq.as_fd(),
            &[kevent_change(0, libc::EVFILT_USER, 0, libc::NOTE_TRIGGER)],
        );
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
