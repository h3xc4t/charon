//! The `Inline` backend: operations proven to finish at once, run during
//! `submit` with no queue, thread or kernel ring.
//!
//! "Proven" is deliberately narrow. A transfer runs inline only on a
//! registered character device whose behaviour the kernel fixes (Linux
//! `/dev/null`, `/dev/zero`, `/dev/full`, recognised by device number when
//! registered, not by path), and only up to [`MAX_BYTES`], so the copy is
//! bounded. Borrowed descriptors are never probed for transfers and never
//! run them inline. `bind` and `listen` run inline on IP and supported
//! Bluetooth sockets, which they never block, and a socket that comes with
//! a setup is created and set up inline (`socket` and `setsockopt` never
//! wait). On Windows, where no other backend creates one, every IPv4 or
//! IPv6 TCP and RFCOMM socket is created here. A timeout runs
//! inline only if its duration is zero. Everything else is declined,
//! untouched, and the next backend is offered it.

use alloc::collections::VecDeque;

use crate::backend::Backend;
use crate::cookie::CompletionCookie;
use crate::coverage::{self, Os};
use crate::cpu::{INLINE_COPY_MAX, MemCopy};
use crate::op::SyscallOpKind;
use crate::op::{LockWait, SocketDomain, SocketType};
#[cfg(windows)]
use crate::op::{SerialAccess, SerialControl};
use crate::options::{self, SocketSetup};
use crate::sys::{self, Driver, Event, Request, Start, Wait};

/// Largest transfer run inline. Reading `/dev/zero` is a `memset` of this
/// size at most; anything larger goes to a backend that does not stall the
/// engine's thread.
pub(crate) const MAX_BYTES: u32 = 64 * 1024;

/// Finished operations, waiting to be collected by the engine.
#[derive(Debug)]
pub(crate) struct Inline {
    ready: VecDeque<Event>,
    /// What the blocking calls reuse, on the engine's thread.
    local: sys::os::Local,
}

impl Inline {
    /// Room for one finished operation per engine slot, so an accepted
    /// operation always has room for its result.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::OutOfMemory`](crate::error::ErrorKind::OutOfMemory) if
    /// the queue cannot be allocated.
    pub(crate) fn new(capacity: usize) -> Result<Self, crate::error::Error> {
        Ok(Self { ready: crate::fallible::deque(capacity)?, local: sys::os::Local::new() })
    }

    /// Whether `Inline::start` claims `request` rather than declining it to the
    /// next backend (so linked graph lowering preserves `Inline` priority).
    pub(crate) const fn handles(request: &Request<'_>) -> bool {
        match *request {
            #[cfg(any(unix, windows))]
            Request::SendHandles { .. } | Request::RecvHandles { .. } => false,
            #[cfg(all(windows, charon_hazmat))]
            Request::DeviceIoControl { .. } => false,
            Request::Timeout { duration } => duration.is_zero(),
            Request::Read { target, buf, .. } | Request::Write { target, buf, .. } => {
                buf.len <= MAX_BYTES
                    && matches!(target.registered, Some(registered) if registered.inline)
            }
            Request::MemCopy { copy } => copy.len() <= INLINE_COPY_MAX,
            #[cfg(feature = "crypto")]
            Request::Crypto(crypto) => crypto.fits_inline(),
            #[cfg(feature = "compression")]
            Request::Compression(comp) => comp.fits_inline(),
            #[cfg(feature = "checksum")]
            Request::Checksum(csum) => csum.fits_inline(),
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Request::Transform(job) => job.fits_inline(),
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            Request::TlsSend { .. } | Request::TlsRecv { .. } => false,
            // The table's word: a command that cannot wait.
            Request::RawFcntl { may_block, .. } => !may_block && cfg!(unix),
            Request::Bind { .. }
            | Request::Listen { .. }
            | Request::Pipe { .. }
            | Request::Socket { setup: Some(_), .. } => true,
            #[cfg(target_os = "linux")]
            Request::FutexWake { .. } => true,
            #[cfg(not(target_os = "linux"))]
            Request::FutexWake { .. } => false,
            // A lock that fails at once and every unlock end without
            // waiting; a waiting lock belongs to the completion port.
            Request::LockFile { wait, .. } => matches!(wait, LockWait::Fail),
            Request::UnlockFile { .. } => true,
            Request::SerialControl { .. } => cfg!(any(unix, windows)),
            // Queries and selection; a transaction drives the bus.
            Request::I2cControl { control, .. } => {
                cfg!(target_os = "linux") && !control.drives_bus()
            }
            Request::PipeDisconnect { .. } => cfg!(windows),
            Request::PipeConnect { .. } => false,
            Request::SetOption { .. } => options::TYPED_TCP_SETUP,
            // Windows creates it during `submit`; the pool does without `Inline`.
            Request::Socket { setup: None, .. } => cfg!(windows),
            Request::LinkTimeout { .. }
            | Request::ReadDirect { .. }
            | Request::WriteDirect { .. }
            | Request::Readv { .. }
            | Request::Writev { .. }
            | Request::ReadvDirect { .. }
            | Request::WritevDirect { .. }
            | Request::SignalWait { .. }
            | Request::WaitChild { .. }
            | Request::Spawn { .. }
            | Request::FutexWait { .. }
            | Request::ResolveDns { .. }
            | Request::WatchVnode { .. }
            | Request::FsSync { .. }
            | Request::RawIoctl { .. }
            | Request::RawUringCmd { .. }
            | Request::Fallocate { .. }
            | Request::Splice { .. }
            | Request::Tee { .. }
            | Request::CopyFileRange { .. }
            | Request::MemAdvise { .. }
            | Request::Vm { .. }
            | Request::MemMap { .. }
            | Request::Recv { .. }
            | Request::Send { .. }
            | Request::SendMsg { .. }
            | Request::RecvMsg { .. }
            | Request::SendZeroCopy { .. }
            | Request::SendMsgZeroCopy { .. }
            | Request::Accept { .. }
            | Request::AcceptMultishot { .. }
            | Request::RecvMultishot { .. }
            | Request::ReadMultishot { .. }
            | Request::Connect { .. }
            | Request::Shutdown { .. }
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
            | Request::RenameAt { .. } => false,
        }
    }
}

impl Inline {
    /// A lock or unlock that cannot wait: a range this system cannot
    /// express is refused before the call, anything else completes.
    #[cfg(unix)]
    fn lock(
        &mut self,
        cookie: CompletionCookie,
        range: crate::op::LockRange,
        call: impl FnOnce() -> Result<u32, crate::error::Error>,
    ) -> Start {
        if let Err(error) = sys::unix::check_lock_range(range) {
            return Start::Rejected(error);
        }
        self.ready.push_back(Event::new(cookie, call()));
        Start::Accepted
    }

    /// `bind` or `listen`, run at once on an IP, Unix-domain, Bluetooth or
    /// VM socket and declined on anything else ([`sys::os::inline_socket`]), and for a
    /// bind that would create a socket file. Borrowed sockets are asked
    /// too: one `getsockname` costs little beside the call itself, which
    /// a socket makes once.
    #[cfg(unix)]
    fn socket_call(
        &mut self,
        cookie: CompletionCookie,
        request: &Request<'_>,
        target: sys::Target<'_>,
    ) -> Start {
        if matches!(request, Request::Bind { address, .. } if address.names_a_path())
            || !sys::os::inline_socket(target.descriptor)
        {
            return Start::Declined;
        }
        // A registered socket keeps the kind it was registered as; one
        // that starts listening would be a listener typed as something
        // else.
        if matches!(request, Request::Listen { .. }) && target.registered.is_some() {
            return Start::Declined;
        }
        let result = sys::os::perform_blocking(request, target.descriptor, &self.local);
        self.ready.push_back(Event::new(cookie, result));
        Start::Accepted
    }

    /// `bind` to an IP, RFCOMM or Hyper-V address, or `listen`, run at once on a
    /// supported stream socket and declined on anything else.
    #[cfg(windows)]
    fn socket_call(
        &mut self,
        cookie: CompletionCookie,
        request: &Request<'_>,
        target: sys::Target<'_>,
    ) -> Start {
        // `listen` never waits on a supported stream socket; a bind to an IP,
        // RFCOMM or Hyper-V address touches no file system.
        let ip = sys::os::ip_stream(target.descriptor);
        let domain = sys::os::stream_domain(target.descriptor);
        if !ip && domain.is_none() {
            return Start::Declined;
        }
        let result =
            if let Request::Bind { address: crate::net::SocketAddress::Ip(address), .. } = *request
                && ip
            {
                sys::os::bind(target.descriptor, address)
            } else if let Request::Bind {
                address: crate::net::SocketAddress::Bluetooth(address),
                ..
            } = *request
                && domain == Some(SocketDomain::Bluetooth(crate::net::BluetoothProtocol::Rfcomm))
            {
                sys::os::bind_bluetooth(target.descriptor, address)
            } else if let Request::Bind {
                address: crate::net::SocketAddress::HyperV(address), ..
            } = *request
                && domain == Some(SocketDomain::HyperV)
            {
                sys::os::bind_hyperv(target.descriptor, address)
            } else if let Request::Listen { backlog, .. } = *request
            // As on Unix, a registered socket keeps its kind.
            && target.registered.is_none()
            {
                sys::os::listen(target.descriptor, backlog)
            } else {
                return Start::Declined;
            };
        self.ready.push_back(Event::new(cookie, result.map(|()| 0)));
        Start::Accepted
    }

    /// `socket` with its setup, if any, both of which never wait.
    /// A setup that fails closes the socket and rejects the operation:
    /// nothing is left of it. A failure to create the socket is the
    /// operation's own, reported as for any backend.
    fn set_up_socket(
        &mut self,
        cookie: CompletionCookie,
        domain: SocketDomain,
        kind: SocketType,
        setup: Option<&SocketSetup<'_>>,
    ) -> Start {
        if let Some(setup) = setup
            && let Err(error) = options::refused(setup)
        {
            return Start::Rejected(error);
        }
        let created = core::cfg_select! {
            unix => { sys::os::new_socket(domain, kind) }
            windows => {{
                let Some(created) = sys::os::new_socket(domain, kind) else {
                    return Start::Declined;
                };
                created
            }}
        };
        let socket = match created {
            Ok(socket) => socket,
            Err(error) => {
                self.ready.push_back(Event::new(cookie, Err(error)));
                return Start::Accepted;
            }
        };
        let borrowed = core::cfg_select! {
            unix => { std::os::fd::AsFd::as_fd(&socket) }
            windows => {
                sys::os::socket_as_handle(std::os::windows::io::AsSocket::as_socket(&socket))
            }
        };
        // Dropping `socket` on the way out closes it.
        if let Some(setup) = setup
            && let Err(error) = options::apply_socket(borrowed, setup)
        {
            return Start::Rejected(error);
        }
        let released = core::cfg_select! {
            unix => { Ok(sys::os::release(socket)) }
            windows => { sys::os::release(socket) }
        };
        self.ready.push_back(Event::new(cookie, released));
        Start::Accepted
    }
}

impl Inline {
    /// A copy between two buffers, run now up to [`INLINE_COPY_MAX`]
    /// bytes, a bounded `memcpy`, and declined above.
    fn copy(&mut self, cookie: CompletionCookie, copy: MemCopy) -> Start {
        if copy.len() > INLINE_COPY_MAX {
            return Start::Declined;
        }
        self.ready.push_back(Event::new(cookie, Ok(copy.run())));
        Start::Accepted
    }
}

impl Driver for Inline {
    fn backend(&self) -> Backend {
        Backend::Inline
    }

    fn supports(&self, kind: SyscallOpKind) -> bool {
        crate::cpu::supports_feature(kind)
            && coverage::native(Backend::Inline, Os::CURRENT).contains(kind)
            && (kind != SyscallOpKind::SetOption || options::TYPED_TCP_SETUP)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one arm per request kind: exhaustive match (AGENTS.md §7)"
    )]
    fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
        let (target, buf) = match *request {
            #[cfg(any(unix, windows))]
            Request::SendHandles { .. } | Request::RecvHandles { .. } => return Start::Declined,
            #[cfg(all(windows, charon_hazmat))]
            Request::DeviceIoControl { .. } => return Start::Declined,
            Request::Timeout { duration } if duration.is_zero() => {
                self.ready.push_back(Event::new(cookie, Ok(0)));
                return Start::Accepted;
            }
            Request::Read { target, buf, .. } | Request::Write { target, buf, .. } => (target, buf),
            Request::MemCopy { copy } => return self.copy(cookie, copy),
            #[cfg(feature = "compression")]
            Request::Compression(comp) => {
                if !comp.fits_inline() {
                    return Start::Declined;
                }
                self.ready.push_back(comp.run(cookie));
                return Start::Accepted;
            }
            #[cfg(feature = "checksum")]
            Request::Checksum(csum) => {
                if !csum.fits_inline() {
                    return Start::Declined;
                }
                self.ready.push_back(csum.run(cookie));
                return Start::Accepted;
            }
            #[cfg(feature = "crypto")]
            Request::Crypto(crypto) => {
                if !crypto.fits_inline() {
                    return Start::Declined;
                }
                self.ready.push_back(crypto.run(cookie));
                return Start::Accepted;
            }
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Request::Transform(job) => {
                if !job.fits_inline() {
                    return Start::Declined;
                }
                self.ready.push_back(job.run(cookie));
                return Start::Accepted;
            }
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            Request::TlsSend { .. } | Request::TlsRecv { .. } => return Start::Declined,
            #[cfg(unix)]
            Request::RawFcntl { target, may_block: false, .. } => {
                let result = sys::os::perform_blocking(request, target.descriptor, &self.local);
                self.ready.push_back(Event::new(cookie, result));
                return Start::Accepted;
            }
            #[cfg(any(target_os = "linux", kqueue, windows))]
            Request::SetOption { target, option } => {
                let result = options::set_option(target.descriptor, option).map(|()| 0);
                self.ready.push_back(Event::new(cookie, result));
                return Start::Accepted;
            }
            #[cfg(not(any(target_os = "linux", kqueue, windows)))]
            Request::SetOption { .. } => return Start::Declined,
            Request::Bind { target, .. } | Request::Listen { target, .. } => {
                return self.socket_call(cookie, request, target);
            }
            #[cfg(unix)]
            Request::LockFile { target, mode, range, wait: LockWait::Fail } => {
                return self.lock(cookie, range, || {
                    sys::unix::lock_file_now(target.descriptor, Some(mode), range)
                });
            }
            #[cfg(unix)]
            Request::UnlockFile { target, range } => {
                return self.lock(cookie, range, || sys::unix::lock_file_now(target.descriptor, None, range));
            }
            // A synchronous handle would queue the call behind its other I/O.
            #[cfg(windows)]
            Request::LockFile { target, mode, range, wait: LockWait::Fail }
                if target.registered.is_some_and(|registered| registered.calls_inline) =>
            {
                let result =
                    sys::windows::lock_file_now(target.descriptor, mode, range, &self.local);
                self.ready.push_back(Event::new(cookie, result));
                return Start::Accepted;
            }
            #[cfg(windows)]
            Request::UnlockFile { target, range } => {
                let result = sys::windows::unlock_file(target.descriptor, range);
                self.ready.push_back(Event::new(cookie, result));
                return Start::Accepted;
            }
            #[cfg(windows)]
            Request::PipeDisconnect { target } => {
                let result = sys::windows::disconnect_pipe(target.descriptor);
                self.ready.push_back(Event::new(cookie, result));
                return Start::Accepted;
            }
            #[cfg(unix)]
            Request::SerialControl { target, control } => {
                let (result, moved) = sys::unix::serial_control(target.descriptor, control);
                self.ready.push_back(Event { moved, ..Event::new(cookie, result) });
                return Start::Accepted;
            }
            // A port is always exclusive: refused intact.
            #[cfg(windows)]
            Request::SerialControl { control: SerialControl::Access(SerialAccess::Shared), .. } => {
                return Start::Declined;
            }
            #[cfg(windows)]
            Request::SerialControl { target, control }
                if target.registered.is_some_and(|registered| registered.calls_inline) =>
            {
                let (result, moved) =
                    sys::windows::serial::serial_control(target.descriptor, control);
                self.ready.push_back(Event { moved, ..Event::new(cookie, result) });
                return Start::Accepted;
            }
            #[cfg(not(unix))]
            Request::SerialControl { .. } => return Start::Declined,
            #[cfg(target_os = "linux")]
            Request::I2cControl { target, control } if !control.drives_bus() => {
                let result = sys::os::perform_blocking(request, target.descriptor, &self.local);
                self.ready.push_back(Event::new(cookie, result));
                return Start::Accepted;
            }
            Request::I2cControl { .. } => return Start::Declined,
            Request::LockFile { .. } | Request::PipeConnect { .. } => return Start::Declined,
            #[cfg(unix)]
            Request::PipeDisconnect { .. } => return Start::Declined,
            Request::Pipe { setup, out } => {
                match sys::os::create_pipe(setup) {
                    Ok(pair) => {
                        // SAFETY: `out` belongs exclusively to this in-flight op.
                        #[allow(unsafe_code, reason = "write created pipe endpoints into engine-owned slot")]
                        unsafe {
                            out.write(pair);
                        }
                        self.ready.push_back(Event::new(cookie, Ok(0)));
                    }
                    Err(error) => self.ready.push_back(Event::new(cookie, Err(error))),
                }
                return Start::Accepted;
            }
            #[cfg(target_os = "linux")]
            Request::FutexWake { word, max_waiters } => {
                let result = sys::unix::futex_wake(word, max_waiters);
                self.ready.push_back(Event::new(cookie, result));
                return Start::Accepted;
            }
            #[cfg(not(target_os = "linux"))]
            Request::FutexWake { .. } => return Start::Declined,
            #[cfg(target_os = "linux")]
            Request::Socket {
                domain: SocketDomain::Tipc | SocketDomain::Ieee802154,
                setup: Some(_),
                ..
            } => return Start::Declined,
            #[cfg(target_os = "macos")]
            Request::Socket {
                domain: SocketDomain::KernelEvent | SocketDomain::KernelControl | SocketDomain::Ndrv,
                setup: Some(_),
                ..
            } => return Start::Declined,
            Request::Socket { domain, kind, setup: Some(setup) } => {
                return self.set_up_socket(cookie, domain, kind, Some(setup));
            }
            #[cfg(windows)]
            Request::Socket { domain, kind, setup: None } => {
                return self.set_up_socket(cookie, domain, kind, None);
            }
            // Without a setup, a backend that may run it later will do.
            #[cfg(unix)]
            Request::Socket { setup: None, .. } => return Start::Declined,
            // Sockets can always block.
            Request::Timeout { .. }
            | Request::ReadDirect { .. }
            | Request::WriteDirect { .. }
            | Request::LinkTimeout { .. }
            | Request::Readv { .. }
            | Request::Writev { .. }
            | Request::ReadvDirect { .. }
            | Request::WritevDirect { .. }
            | Request::SignalWait { .. }
            | Request::WaitChild { .. }
            | Request::Spawn { .. }
            | Request::FutexWait { .. }
            | Request::ResolveDns { .. }
            | Request::WatchVnode { .. }
            // One that can wait goes to the pool, behind Q11.
            | Request::RawFcntl { .. }
            | Request::RawIoctl { .. }
            | Request::RawUringCmd { .. }
            | Request::FsSync { .. }
            | Request::Fallocate { .. }
            | Request::Splice { .. }
            | Request::Tee { .. }
            | Request::CopyFileRange { .. }
            | Request::MemAdvise { .. }
            | Request::Vm { .. }
            | Request::MemMap { .. }
            | Request::Recv { .. }
            | Request::Send { .. }
            | Request::SendMsg { .. }
            | Request::RecvMsg { .. }
            | Request::SendZeroCopy { .. }
            | Request::SendMsgZeroCopy { .. }
            | Request::Accept { .. }
            | Request::AcceptMultishot { .. }
            | Request::RecvMultishot { .. }
            | Request::ReadMultishot { .. }
            | Request::Connect { .. }
            | Request::Shutdown { .. }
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
            | Request::RenameAt { .. } => return Start::Declined,
        };
        // Only registered descriptors were classified; probing a borrowed
        // one would cost a syscall on every small transfer.
        if buf.len > MAX_BYTES || !target.registered.is_some_and(|registered| registered.inline) {
            return Start::Declined;
        }
        let result = sys::os::perform_blocking(request, target.descriptor, &self.local);
        self.ready.push_back(Event::new(cookie, result));
        Start::Accepted
    }

    /// Nothing to stop: an accepted operation has already finished, and its
    /// result is reported as it is.
    fn cancel(&mut self, _cookie: CompletionCookie) {}

    fn poll(&mut self, out: &mut VecDeque<Event>, _wait: Wait) -> Result<(), crate::error::Error> {
        out.append(&mut self.ready);
        Ok(())
    }
}
