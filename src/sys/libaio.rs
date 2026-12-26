//! Linux native AIO for explicitly-offset direct file transfers.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::mem::{align_of, offset_of, size_of};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};

use super::secondary::RegistrationNamespace;
use super::{Driver as DriverTrait, Event, HeldDescriptor, Request, Start, Wait};
use crate::backend::Backend;
use crate::cookie::CompletionCookie;
use crate::coverage::{self, Os};
use crate::direct::DirectAlign;
use crate::error::{Error, ErrorKind};
use crate::op::{OwnedDescriptor, SyscallOpKind};
use crate::slots::BySlot;

const IOCB_CMD_PREAD: u16 = 0;
const IOCB_CMD_PWRITE: u16 = 1;
const IOCB_FLAG_RESFD: u32 = 1;

/// Linux `include/uapi/linux/aio_abi.h`: `struct iocb`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
#[expect(clippy::struct_field_names, reason = "field names must match the Linux AIO UAPI ABI")]
struct IoCb {
    aio_data: u64,
    #[cfg(target_endian = "little")]
    aio_key: u32,
    #[cfg(target_endian = "little")]
    aio_rw_flags: u32,
    #[cfg(target_endian = "big")]
    aio_rw_flags: u32,
    #[cfg(target_endian = "big")]
    aio_key: u32,
    aio_lio_opcode: u16,
    aio_reqprio: i16,
    aio_fildes: u32,
    aio_buf: u64,
    aio_nbytes: u64,
    aio_offset: i64,
    aio_reserved2: u64,
    aio_flags: u32,
    aio_resfd: u32,
}

/// Linux `include/uapi/linux/aio_abi.h`: `struct io_event`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct IoEvent {
    data: u64,
    _obj: u64,
    res: i64,
    res2: i64,
}

const _: () = {
    assert!(size_of::<IoCb>() == 64);
    assert!(align_of::<IoCb>() == align_of::<u64>());
    #[cfg(target_endian = "little")]
    assert!(offset_of!(IoCb, aio_key) == 8);
    #[cfg(target_endian = "big")]
    assert!(offset_of!(IoCb, aio_key) == 12);
    assert!(offset_of!(IoCb, aio_flags) == 56);
    assert!(size_of::<IoEvent>() == 32);
};

#[derive(Debug)]
struct Pending {
    iocb: IoCb,
    _descriptor: HeldDescriptor,
    len: u32,
}

/// Registered secondary driver. The primary owns the wait and its eventfd;
/// the engine thread submits, cancels and drains this context.
#[derive(Debug)]
pub(crate) struct Driver<'env> {
    context: libc::c_ulong,
    _eventfd: BorrowedFd<'env>,
    resfd: u32,
    pending: BySlot<Pending>,
    events: Vec<IoEvent>,
    ready: VecDeque<Event>,
    cancel_error: Option<Error>,
}

impl<'env> Driver<'env> {
    /// Creates a native AIO context or returns the kernel's probe error.
    pub(crate) fn new(capacity: usize, eventfd: BorrowedFd<'env>) -> Result<Self, Error> {
        if capacity == 0 {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        let event_count =
            u32::try_from(capacity).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        let resfd =
            u32::try_from(eventfd.as_raw_fd()).map_err(|_| Error::new(ErrorKind::BadDescriptor))?;
        let pending = BySlot::new(capacity)?;
        let mut events = crate::fallible::vec(capacity)?;
        events.resize(capacity, IoEvent::default());
        let ready = crate::fallible::deque(capacity)?;
        let mut context = 0;
        // SAFETY: `context` is writable for the syscall's output. `event_count`
        // is the requested number of events for this engine's fixed capacity.
        let result = unsafe { libc::syscall(libc::SYS_io_setup, event_count, &raw mut context) };
        if result < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if result != 0 {
            return Err(Error::new(ErrorKind::Other));
        }
        Ok(Self { context, _eventfd: eventfd, resfd, pending, events, ready, cancel_error: None })
    }

    /// Records only registered regular files known to be opened with `O_DIRECT`.
    pub(crate) fn register_file(
        descriptor: &OwnedDescriptor,
        direct: Option<DirectAlign>,
        namespace: &mut RegistrationNamespace,
    ) {
        let regular = direct.is_some()
            && rustix::fs::fstat(descriptor.as_fd()).is_ok_and(|stat| {
                rustix::fs::FileType::from_raw_mode(stat.st_mode)
                    == rustix::fs::FileType::RegularFile
            });
        if regular {
            namespace.record_registered(Backend::LinuxLibaio);
        } else {
            namespace.record_declined(Backend::LinuxLibaio);
        }
    }

    pub(crate) fn unregister_file(namespace: &mut RegistrationNamespace) {
        namespace.clear(Backend::LinuxLibaio);
    }

    fn submit(
        &mut self,
        cookie: CompletionCookie,
        target: super::Target<'_>,
        buf: super::RawBuf,
        offset: u64,
        opcode: u16,
    ) -> Start {
        let descriptor = match target.persist() {
            Ok(descriptor) => descriptor,
            Err(error) => return Start::Rejected(error),
        };
        let Ok(fd) = u32::try_from(target.descriptor.as_raw_fd()) else {
            return Start::Rejected(Error::new(ErrorKind::BadDescriptor));
        };
        let Ok(offset) = i64::try_from(offset) else {
            return Start::Rejected(Error::new(ErrorKind::InvalidInput));
        };
        let Ok(address) = u64::try_from(buf.ptr.as_ptr().addr()) else {
            return Start::Rejected(Error::new(ErrorKind::InvalidInput));
        };
        let pending = Pending {
            iocb: IoCb {
                aio_data: cookie.raw_value(),
                aio_lio_opcode: opcode,
                aio_fildes: fd,
                aio_buf: address,
                aio_nbytes: u64::from(buf.len),
                aio_offset: offset,
                aio_flags: IOCB_FLAG_RESFD,
                aio_resfd: self.resfd,
                ..IoCb::default()
            },
            _descriptor: descriptor,
            len: buf.len,
        };
        if self.pending.insert(cookie, pending).is_err() {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        let Some(pending) = self.pending.get_mut(cookie) else {
            return Start::Rejected(Error::new(ErrorKind::Other));
        };
        let mut iocb_ptr = &raw mut pending.iocb;
        // SAFETY: the iocb pointer array lives through the call; its target
        // and buffer stay held in the engine slot until terminal completion.
        let submitted = unsafe {
            libc::syscall(
                libc::SYS_io_submit,
                self.context,
                libc::c_long::from(1_i32),
                &raw mut iocb_ptr,
            )
        };
        if submitted > 0 {
            return Start::Accepted;
        }
        self.pending.remove(cookie);
        if submitted == 0 {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EAGAIN) {
            Start::Rejected(Error::with_os_code(ErrorKind::Busy, libc::EAGAIN))
        } else {
            Start::Rejected(error.into())
        }
    }

    fn complete(&mut self, event: IoEvent) -> Result<Event, Error> {
        let cookie = CompletionCookie::new_with_raw_value(event.data);
        let pending = self.pending.remove(cookie).ok_or(Error::new(ErrorKind::Other))?;
        let result = if event.res2 != 0 {
            Err(Error::new(ErrorKind::Other))
        } else if event.res < 0 {
            match event.res.checked_neg().and_then(|code| i32::try_from(code).ok()) {
                Some(errno) => Err(std::io::Error::from_raw_os_error(errno).into()),
                None => Err(Error::new(ErrorKind::InvalidData)),
            }
        } else {
            match u32::try_from(event.res) {
                Ok(bytes) if bytes <= pending.len => Ok(bytes),
                Ok(_) | Err(_) => Err(Error::new(ErrorKind::Other)),
            }
        };
        Ok(Event::new(cookie, result))
    }

    /// Whether a poll would report nothing: no request is in the kernel and
    /// no result or error is kept.
    pub(super) fn is_idle(&self) -> bool {
        self.pending.is_empty() && self.ready.is_empty() && self.cancel_error.is_none()
    }

    fn drain(&mut self, out: &mut VecDeque<Event>) -> Result<(), Error> {
        loop {
            let event_count = libc::c_long::try_from(self.events.len())
                .map_err(|_| Error::new(ErrorKind::InvalidInput))?;
            // SAFETY: `events` has `event_count` initialized entries for the
            // kernel to fill. The null timeout and min_nr=0 make this nonblocking.
            let received = unsafe {
                libc::syscall(
                    libc::SYS_io_getevents,
                    self.context,
                    libc::c_long::from(0_i32),
                    event_count,
                    self.events.as_mut_ptr(),
                    core::ptr::null_mut::<libc::timespec>(),
                )
            };
            if received < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            if received < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let count =
                usize::try_from(received).map_err(|_| Error::new(ErrorKind::InvalidData))?;
            if count > self.events.len() {
                return Err(Error::new(ErrorKind::InvalidData));
            }
            if count == 0 {
                return Ok(());
            }
            let mut first_error = None;
            for index in 0..count {
                let result = self
                    .events
                    .get(index)
                    .copied()
                    .ok_or(Error::new(ErrorKind::Other))
                    .and_then(|event| self.complete(event));
                match result {
                    Ok(event) => out.push_back(event),
                    Err(error) => _ = first_error.get_or_insert(error),
                }
            }
            if let Some(error) = first_error {
                return Err(error);
            }
        }
    }
}

impl DriverTrait for Driver<'_> {
    fn backend(&self) -> Backend {
        Backend::LinuxLibaio
    }

    fn supports(&self, kind: SyscallOpKind) -> bool {
        coverage::native(Backend::LinuxLibaio, Os::Linux).contains(kind)
    }

    fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
        let (target, buf, offset, opcode) = match *request {
            Request::ReadDirect { target, buf, offset } => (target, buf, offset, IOCB_CMD_PREAD),
            Request::WriteDirect { target, buf, offset } => (target, buf, offset, IOCB_CMD_PWRITE),
            #[cfg(feature = "crypto")]
            Request::Crypto(_) => return Start::Declined,
            #[cfg(feature = "compression")]
            Request::Compression(_) => return Start::Declined,
            #[cfg(feature = "checksum")]
            Request::Checksum(_) => return Start::Declined,
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Request::Transform(_) => return Start::Declined,
            Request::Read { .. }
            | Request::Write { .. }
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
        if !file.secondary.is_registered(Backend::LinuxLibaio) {
            return Start::Declined;
        }
        self.submit(cookie, target, buf, offset, opcode)
    }

    fn cancel(&mut self, cookie: CompletionCookie) {
        let Some(pending) = self.pending.get_mut(cookie) else {
            return;
        };
        let mut event = IoEvent::default();
        // SAFETY: this is the exact iocb submitted for `cookie`; its slot and
        // result storage remain allocated while the engine owns the operation.
        let canceled = unsafe {
            libc::syscall(libc::SYS_io_cancel, self.context, &raw mut pending.iocb, &raw mut event)
        };
        if canceled != 0 {
            let error = std::io::Error::last_os_error();
            // A completion can win cancellation (`EAGAIN`), regular files have
            // no `ki_cancel` (`EINVAL`), and Linux >= 3.10 returns `EINPROGRESS`
            // for an accepted async cancel; in each case `io_getevents` delivers
            // the terminal event.
            if !matches!(
                error.raw_os_error(),
                Some(libc::EAGAIN | libc::EINVAL | libc::EINPROGRESS)
            ) {
                self.cancel_error = Some(error.into());
            }
            return;
        }
        if event.data != cookie.raw_value() {
            self.pending.remove(cookie);
            self.ready.push_back(Event::new(cookie, Err(Error::new(ErrorKind::Other))));
            return;
        }
        match self.complete(event) {
            Ok(event) => self.ready.push_back(event),
            Err(error) => self.cancel_error = Some(error),
        }
    }

    fn poll(&mut self, out: &mut VecDeque<Event>, _wait: Wait) -> Result<(), Error> {
        out.append(&mut self.ready);
        self.drain(out)?;
        self.cancel_error.take().map_or(Ok(()), Err)
    }
}

impl Drop for Driver<'_> {
    fn drop(&mut self) {
        // SAFETY: this context was created by `io_setup`; engine teardown
        // has drained it, or leaked operation buffers if draining failed.
        let destroyed = unsafe { libc::syscall(libc::SYS_io_destroy, self.context) };
        if destroyed < 0 {
            self.pending.leak();
        }
    }
}
