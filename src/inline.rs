//! The `Inline` backend: operations proven to finish at once, run during
//! `submit` with no queue, thread or kernel ring.
//!
//! "Proven" is deliberately narrow. A transfer runs inline only on a
//! registered character device whose behaviour the kernel fixes (Linux
//! `/dev/null`, `/dev/zero`, `/dev/full`, recognised by device number when
//! registered, not by path), and only up to [`MAX_BYTES`], so the copy is
//! bounded. Borrowed descriptors are never probed for transfers and never
//! run them inline. `bind` and `listen` run inline on an IP socket, which
//! they never block, and a socket that comes with a setup is created and
//! set up inline (`socket` and `setsockopt` never wait). A timeout runs
//! inline only if its duration is zero. Everything else is declined,
//! untouched, and the next backend is offered it.

use alloc::collections::VecDeque;

use crate::backend::Backend;
use crate::cookie::CompletionCookie;
use crate::coverage::{self, Os};
use crate::cpu::{INLINE_COPY_MAX, MemCopy};
use crate::op::SyscallOpKind;
#[cfg(unix)]
use crate::op::{SocketDomain, SocketType};
#[cfg(unix)]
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
    pub(crate) fn new(capacity: usize) -> Self {
        Self { ready: VecDeque::with_capacity(capacity), local: sys::os::Local::new() }
    }

    /// Whether `Inline::start` claims `request` rather than declining it to the
    /// next backend (so linked graph lowering preserves `Inline` priority).
    pub(crate) const fn handles(request: &Request<'_>) -> bool {
        match *request {
            #[cfg(all(windows, charon_hazmat))]
            Request::DeviceIoControl { .. } => false,
            Request::Timeout { duration } => duration.is_zero(),
            Request::Read { target, buf, .. } | Request::Write { target, buf, .. } => {
                buf.len <= MAX_BYTES
                    && matches!(target.registered, Some(registered) if registered.inline)
            }
            Request::MemCopy { copy } => copy.len() <= INLINE_COPY_MAX,
            // The table's word: a command that cannot wait.
            Request::RawFcntl { may_block, .. } => !may_block && cfg!(unix),
            Request::Bind { .. }
            | Request::Listen { .. }
            | Request::Socket { setup: Some(_), .. } => {
                cfg!(unix)
            }
            Request::LinkTimeout { .. }
            | Request::ReadDirect { .. }
            | Request::WriteDirect { .. }
            | Request::Readv { .. }
            | Request::Writev { .. }
            | Request::ReadvDirect { .. }
            | Request::WritevDirect { .. }
            | Request::SignalWait { .. }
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
            | Request::SendZeroCopy { .. }
            | Request::Socket { setup: None, .. }
            | Request::Accept { .. }
            | Request::AcceptMultishot { .. }
            | Request::RecvMultishot { .. }
            | Request::Connect { .. }
            | Request::Shutdown { .. }
            | Request::OpenAt { .. }
            | Request::Close { .. }
            | Request::Statx { .. }
            | Request::MkdirAt { .. }
            | Request::UnlinkAt { .. }
            | Request::RenameAt { .. } => false,
        }
    }
}

impl Inline {
    /// `bind` or `listen`, run at once on an IP or Unix-domain socket and
    /// declined on anything else ([`sys::os::inline_socket`]), and for a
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

    /// `socket` with its setup, both of which never wait.
    /// A setup that fails closes the socket and rejects the operation:
    /// nothing is left of it. A failure to create the socket is the
    /// operation's own, reported as for any backend.
    #[cfg(unix)]
    fn set_up_socket(
        &mut self,
        cookie: CompletionCookie,
        domain: SocketDomain,
        kind: SocketType,
        setup: &SocketSetup<'_>,
    ) -> Start {
        if let Err(error) = options::refused(setup) {
            return Start::Rejected(error);
        }
        let socket = match sys::os::new_socket(domain, kind) {
            Ok(socket) => socket,
            Err(error) => {
                self.ready.push_back(Event::new(cookie, Err(error)));
                return Start::Accepted;
            }
        };
        // Dropping `socket` on the way out closes it.
        if let Err(error) = options::apply_socket(std::os::fd::AsFd::as_fd(&socket), setup) {
            return Start::Rejected(error);
        }
        self.ready.push_back(Event::new(cookie, Ok(sys::os::release(socket))));
        Start::Accepted
    }

    /// No Windows socket is set up here yet.
    #[cfg(windows)]
    #[expect(clippy::unused_self, reason = "same signature as on Unix")]
    const fn socket_call(
        &mut self,
        _cookie: CompletionCookie,
        _request: &Request<'_>,
        _target: sys::Target<'_>,
    ) -> Start {
        Start::Declined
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
        coverage::native(Backend::Inline, Os::CURRENT).contains(kind)
    }

    fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
        let (target, buf) = match *request {
            #[cfg(all(windows, charon_hazmat))]
            Request::DeviceIoControl { .. } => return Start::Declined,
            Request::Timeout { duration } if duration.is_zero() => {
                self.ready.push_back(Event::new(cookie, Ok(0)));
                return Start::Accepted;
            }
            Request::Read { target, buf, .. } | Request::Write { target, buf, .. } => (target, buf),
            Request::MemCopy { copy } => return self.copy(cookie, copy),
            #[cfg(unix)]
            Request::RawFcntl { target, may_block: false, .. } => {
                let result = sys::os::perform_blocking(request, target.descriptor, &self.local);
                self.ready.push_back(Event::new(cookie, result));
                return Start::Accepted;
            }
            Request::Bind { target, .. } | Request::Listen { target, .. } => {
                return self.socket_call(cookie, request, target);
            }
            #[cfg(unix)]
            Request::Socket { domain, kind, setup: Some(setup) } => {
                return self.set_up_socket(cookie, domain, kind, setup);
            }
            // No Windows socket is created here yet.
            #[cfg(windows)]
            Request::Socket { setup: Some(_), .. } => return Start::Declined,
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
            | Request::SendZeroCopy { .. }
            // Without a setup, a backend that may run it later will do.
            | Request::Socket { setup: None, .. }
            | Request::Accept { .. }
            | Request::AcceptMultishot { .. }
            | Request::RecvMultishot { .. }
            | Request::Connect { .. }
            | Request::Shutdown { .. }
            | Request::OpenAt { .. }
            | Request::Close { .. }
            | Request::Statx { .. }
            | Request::MkdirAt { .. }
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
