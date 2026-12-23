//! Paths handed to the kernel, and the buffers file metadata and signals
//! come back in.
//!
//! A path operation's path stays with the engine until the operation's
//! terminal completion: io_uring copies it only when it prepares the entry,
//! which for a staged or linked operation happens after `submit` returns,
//! and pool workers read it on another thread. A metadata buffer is
//! written by the kernel or a worker after `submit` returns, in the same
//! way.
#![allow(
    unsafe_code,
    reason = "the kernel reads paths and writes metadata through raw pointers; a `CString` or \
              `Box` held instead would assert uniqueness on every move (AGENTS §9)"
)]

use alloc::ffi::CString;
use core::ffi::{CStr, c_char};
use core::net::SocketAddr;
use core::ptr::NonNull;

/// A NUL-terminated path the engine can hand to the kernel.
///
/// Built from a [`CString`], which rules out interior NUL bytes, and turned
/// back into one with [`into_c_string`](Self::into_c_string), so a path
/// travels through an operation and back without being copied.
///
/// A relative path is resolved against its operation's directory, or the
/// process's current directory, when the operation runs, not when it is
/// submitted.
pub struct KernelPath {
    /// From `CString::into_raw`; freed by `CString::from_raw` exactly once,
    /// in `into_c_string` or `drop`.
    ptr: NonNull<c_char>,
}

// SAFETY: `KernelPath` owns its allocation exclusively, like the `CString`
// it came from, which is `Send`; nothing about it is tied to a thread.
unsafe impl Send for KernelPath {}

// SAFETY: shared access only reads the bytes, as for `CString`, which is
// `Sync`.
unsafe impl Sync for KernelPath {}

impl KernelPath {
    /// The path, borrowed.
    #[must_use]
    pub const fn as_c_str(&self) -> &CStr {
        // SAFETY: `ptr` came from `CString::into_raw`, so it points at a
        // NUL-terminated allocation that lives as long as `self`, and only
        // shared references to it are ever made.
        unsafe { CStr::from_ptr(self.ptr.as_ptr()) }
    }

    /// The path back as a [`CString`], without copying it.
    #[must_use]
    pub fn into_c_string(self) -> CString {
        let this = core::mem::ManuallyDrop::new(self);
        // SAFETY: `ptr` came from `CString::into_raw` and is reclaimed only
        // here, since `drop` will not run for `this`.
        unsafe { CString::from_raw(this.ptr.as_ptr()) }
    }

    /// The address the kernel reads, valid until `self` is dropped or
    /// turned back into a `CString`. Moving `self` does not move it.
    pub(crate) const fn as_ptr(&self) -> NonNull<c_char> {
        self.ptr
    }
}

impl From<CString> for KernelPath {
    fn from(path: CString) -> Self {
        let ptr = CString::into_raw(path);
        // SAFETY: `into_raw` returns the address of a live allocation,
        // which is never null.
        Self { ptr: unsafe { NonNull::new_unchecked(ptr) } }
    }
}

impl Drop for KernelPath {
    fn drop(&mut self) {
        // SAFETY: `ptr` came from `CString::into_raw`, and `into_c_string`
        // (the only other reclaimer) keeps `drop` from running.
        drop(unsafe { CString::from_raw(self.ptr.as_ptr()) });
    }
}

impl core::fmt::Debug for KernelPath {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("KernelPath").field(&self.as_c_str()).finish()
    }
}

impl PartialEq for KernelPath {
    fn eq(&self, other: &Self) -> bool {
        self.as_c_str() == other.as_c_str()
    }
}

impl Eq for KernelPath {}

/// A path's address, as a driver sees it. The engine keeps the
/// [`KernelPath`] it came from alive until the operation's terminal event.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RawPath(NonNull<c_char>);

impl RawPath {
    pub(crate) const fn new(path: &KernelPath) -> Self {
        Self(path.as_ptr())
    }

    #[cfg_attr(
        not(any(target_os = "linux", test)),
        expect(dead_code, reason = "only io_uring takes it")
    )]
    pub(crate) const fn as_ptr(self) -> *const c_char {
        self.0.as_ptr()
    }

    /// The path, for a pool worker or a lookup on IOCP.
    ///
    /// # Safety
    ///
    /// The operation must be in flight: the engine keeps the path alive and
    /// unchanged until its terminal event.
    pub(crate) const unsafe fn as_c_str<'a>(self) -> &'a CStr {
        // SAFETY: a `KernelPath`'s address, NUL-terminated and alive for as
        // long as the caller's contract says.
        unsafe { CStr::from_ptr(self.0.as_ptr()) }
    }
}

/// Native metadata returned by the platform.
#[cfg(target_os = "linux")]
pub(crate) type StatStorage = rustix::fs::Statx;
#[cfg(any(kqueue, target_os = "redox", event_ports))]
pub(crate) type StatStorage = rustix::fs::Stat;
#[cfg(windows)]
pub(crate) type StatStorage = crate::sys::windows::WinStat;
#[cfg(not(any(target_os = "linux", kqueue, target_os = "redox", event_ports, windows)))]
pub(crate) type StatStorage = u8;

/// Room for the metadata [`SyscallOp::Statx`](crate::op::SyscallOp::Statx)
/// asks for. The kernel writes it after `submit` returns; the engine
/// decodes it into a [`Metadata`](crate::op::Metadata) on success and hands
/// the buffer back in [`Done::Statx`](crate::op::Done::Statx), so it can be
/// reused without another allocation.
pub struct MetadataBuf {
    /// From `Box::into_non_null`; freed by `Box::from_non_null` exactly once, in
    /// `drop`.
    ptr: NonNull<core::mem::MaybeUninit<StatStorage>>,
}

// SAFETY: `MetadataBuf` owns its allocation exclusively, like the `Box` it
// came from; the engine writes it only while it owns the buffer.
unsafe impl Send for MetadataBuf {}

// SAFETY: no method reads or writes the buffer through `&self` outside the
// engine, which holds the buffer exclusively while it is written.
unsafe impl Sync for MetadataBuf {}

impl MetadataBuf {
    /// Allocates an empty buffer.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::OutOfMemory`](crate::error::ErrorKind::OutOfMemory) if
    /// the allocator refuses.
    pub fn try_new() -> Result<Self, crate::error::Error> {
        let ptr = Box::into_non_null(crate::fallible::uninit_box::<StatStorage>()?);
        Ok(Self { ptr })
    }

    /// Where the kernel writes.
    pub(crate) const fn raw(&self) -> RawMetadata {
        RawMetadata(self.ptr)
    }

    /// The metadata a successful operation wrote.
    ///
    /// # Safety
    ///
    /// An operation that fills the buffer completed successfully, and
    /// nothing writes it any more.
    #[cfg(any(target_os = "linux", kqueue, target_os = "redox", event_ports, windows))]
    pub(crate) const unsafe fn read(&self) -> StatStorage {
        // SAFETY: the allocation is live and aligned, and nothing writes it
        // meanwhile (the caller's contract).
        let value = unsafe { self.ptr.as_ptr().read() };
        // SAFETY: the caller's contract: the kernel or a worker wrote the
        // native metadata value.
        unsafe { value.assume_init() }
    }
}

impl Drop for MetadataBuf {
    fn drop(&mut self) {
        // SAFETY: `ptr` came from `Box::into_non_null` and is reclaimed only here.
        drop(unsafe { Box::from_non_null(self.ptr) });
    }
}

impl core::fmt::Debug for MetadataBuf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MetadataBuf").finish_non_exhaustive()
    }
}

/// A metadata buffer's address, as a driver sees it. The engine keeps the
/// [`MetadataBuf`] alive and untouched until the operation's terminal event.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RawMetadata(NonNull<core::mem::MaybeUninit<StatStorage>>);

impl RawMetadata {
    #[cfg_attr(
        not(any(target_os = "linux", kqueue, target_os = "redox", event_ports, windows, test)),
        expect(dead_code, reason = "no metadata route on this target")
    )]
    pub(crate) const fn as_ptr(self) -> *mut StatStorage {
        self.0.as_ptr().cast()
    }

    /// Stores a worker's result.
    ///
    /// # Safety
    ///
    /// The operation must be in flight, and nothing else may access the
    /// buffer meanwhile.
    #[cfg(any(target_os = "linux", kqueue, target_os = "redox", event_ports, windows))]
    pub(crate) const unsafe fn write(self, value: StatStorage) {
        // SAFETY: the buffer is allocated, aligned and exclusively the
        // operation's while it is in flight.
        unsafe { self.as_ptr().write(value) };
    }
}

/// The signals [`SyscallOp::SignalWait`](crate::op::SyscallOp::SignalWait)
/// waits for, and room for the record of the one it takes.
///
/// On Linux it holds a signalfd for the set, made by [`new`](Self::new),
/// so running out of descriptors is an error there and never a failed
/// wait. The kernel (Linux) or the kqueue or IOCP driver writes the record after
/// `submit` returns; the engine decodes it into a
/// [`SignalInfo`](crate::op::SignalInfo) and hands the buffer back in
/// [`Done::SignalWait`](crate::op::Done::SignalWait), for the next wait.
#[cfg_attr(
    not(any(target_os = "linux", kqueue, windows)),
    expect(
        missing_copy_implementations,
        reason = "owns a descriptor and an allocation on Unix, the same type everywhere"
    )
)]
pub struct SignalBuf {
    #[cfg(target_os = "linux")]
    fd: std::os::fd::OwnedFd,
    /// From `Box::into_non_null`; freed by `Box::from_non_null` exactly once, in
    /// `drop`.
    #[cfg(any(target_os = "linux", kqueue, windows))]
    ptr: NonNull<core::mem::MaybeUninit<crate::sys::signal::Record>>,
    signals: crate::op::SignalSet,
    /// No backend on this system waits for signals yet, so there is no
    /// buffer to make.
    #[cfg(not(any(target_os = "linux", kqueue, windows)))]
    never: !,
}

// SAFETY: `SignalBuf` owns its allocation exclusively, like the `Box` it
// came from, and its descriptor; the engine lets the kernel or the driver
// write the record only while it owns the buffer.
unsafe impl Send for SignalBuf {}

// SAFETY: no method reads or writes the record through `&self` outside the
// engine, which holds the buffer exclusively while it is written.
unsafe impl Sync for SignalBuf {}

impl SignalBuf {
    /// A buffer for waiting on `signals`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::error::ErrorKind::InvalidInput)
    /// for an empty set or a real-time signal past this system's
    /// `SIGRTMAX`, the kernel's error if it cannot make the signalfd
    /// (out of descriptors), and
    /// [`ErrorKind::Unsupported`](crate::error::ErrorKind::Unsupported)
    /// outside Linux, macOS, FreeBSD, DragonFly and Windows, so far.
    #[cfg(target_os = "linux")]
    pub fn new(signals: crate::op::SignalSet) -> Result<Self, crate::error::Error> {
        let fd = crate::sys::signal::open(signals)?;
        let ptr = Box::into_non_null(crate::fallible::uninit_box()?);
        Ok(Self { fd, ptr, signals })
    }

    /// A buffer for waiting on `signals`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::error::ErrorKind::InvalidInput)
    /// for an empty set or a real-time signal past this system's
    /// `SIGRTMAX` (Apple systems have none).
    #[cfg(kqueue)]
    pub fn new(signals: crate::op::SignalSet) -> Result<Self, crate::error::Error> {
        crate::sys::signal::check(signals)?;
        let ptr = Box::into_non_null(crate::fallible::uninit_box()?);
        Ok(Self { ptr, signals })
    }

    /// A buffer for waiting on `signals`: those a console control event
    /// stands for (`Interrupt` for Ctrl-C, `Quit` for Ctrl-Break, `Hangup`
    /// for closing the console, `Terminate` for logging off or shutting
    /// down).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::error::ErrorKind::InvalidInput)
    /// for an empty set or a signal no console event stands for, real-time
    /// ones included.
    #[cfg(windows)]
    pub fn new(signals: crate::op::SignalSet) -> Result<Self, crate::error::Error> {
        crate::sys::signal::check(signals)?;
        let ptr = Box::into_non_null(crate::fallible::uninit_box()?);
        Ok(Self { ptr, signals })
    }

    /// A buffer for waiting on `signals`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Unsupported`](crate::error::ErrorKind::Unsupported):
    /// no backend on this system waits for signals yet.
    #[cfg(not(any(target_os = "linux", kqueue, windows)))]
    pub const fn new(signals: crate::op::SignalSet) -> Result<Self, crate::error::Error> {
        let _ = signals;
        Err(crate::error::Error::new(crate::error::ErrorKind::Unsupported))
    }

    /// The signals it waits for.
    #[must_use]
    pub const fn signals(&self) -> crate::op::SignalSet {
        self.signals
    }

    /// The signalfd, borrowed for as long as the caller says, and where the
    /// kernel writes.
    ///
    /// # Safety
    ///
    /// The descriptor and the record are used only while this buffer is
    /// alive: the engine keeps it in the operation's slot until the
    /// terminal event.
    #[cfg(target_os = "linux")]
    pub(crate) unsafe fn raw<'a>(&self) -> (std::os::fd::BorrowedFd<'a>, NonNull<u8>) {
        use std::os::fd::AsRawFd as _;
        // SAFETY: the descriptor is open while `self` lives, which the
        // caller's contract extends over every use.
        let fd = unsafe { std::os::fd::BorrowedFd::borrow_raw(self.fd.as_raw_fd()) };
        (fd, self.ptr.cast())
    }

    /// Where the driver writes the record.
    ///
    /// # Safety
    ///
    /// The record is written only while this buffer is alive: the engine
    /// keeps it in the operation's slot until the terminal event.
    #[cfg(any(kqueue, windows))]
    pub(crate) const unsafe fn raw(&self) -> NonNull<u8> {
        self.ptr.cast()
    }

    /// The record a successful wait wrote.
    ///
    /// # Safety
    ///
    /// A wait on this buffer completed with a full record, and nothing
    /// writes it any more.
    #[cfg(any(target_os = "linux", kqueue, windows))]
    pub(crate) const unsafe fn read(&self) -> crate::sys::signal::Record {
        // SAFETY: the allocation is live and aligned, and nothing writes it
        // meanwhile (the caller's contract).
        let value = unsafe { self.ptr.as_ptr().read() };
        // SAFETY: the caller's contract: the kernel or the driver wrote a
        // whole, valid record.
        unsafe { value.assume_init() }
    }

    /// Proof that no value exists on this system.
    #[cfg(not(any(target_os = "linux", kqueue, windows)))]
    pub(crate) const fn unreachable(&self) -> ! {
        match self.never {}
    }
}

#[cfg(any(target_os = "linux", kqueue, windows))]
impl Drop for SignalBuf {
    fn drop(&mut self) {
        // SAFETY: `ptr` came from `Box::into_non_null` and is reclaimed only here.
        drop(unsafe { Box::from_non_null(self.ptr) });
    }
}

impl core::fmt::Debug for SignalBuf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SignalBuf").field("signals", &self.signals).finish_non_exhaustive()
    }
}

/// What an [`AddrBuf`] holds: the addresses kept, and how many the lookup
/// found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Addrs {
    kept: heapless::Vec<SocketAddr, { AddrBuf::CAPACITY }>,
    found: usize,
}

impl Addrs {
    /// The first [`AddrBuf::CAPACITY`] of `addresses`, in order, and how
    /// many there were in all: the rest are counted, never dropped silently.
    #[cfg_attr(
        not(any(target_os = "linux", kqueue, windows, test)),
        expect(dead_code, reason = "only the Unix pool and IOCP resolve names")
    )]
    pub(crate) fn collect(addresses: impl IntoIterator<Item = SocketAddr>) -> Self {
        let mut this = Self::default();
        for address in addresses {
            // A full list counts what it cannot keep.
            this.kept.push(address).ok();
            this.found = this.found.saturating_add(1);
        }
        this
    }

    /// How many the lookup found.
    #[cfg_attr(
        not(any(target_os = "linux", kqueue, windows, test)),
        expect(dead_code, reason = "only the Unix pool and IOCP resolve names")
    )]
    pub(crate) const fn found(&self) -> usize {
        self.found
    }
}

/// Room for the addresses [`SyscallOp::ResolveDns`](crate::op::SyscallOp::ResolveDns)
/// finds: up to [`CAPACITY`](Self::CAPACITY), with no allocation per
/// lookup. A worker fills it after `submit` returns; the engine hands it
/// back in [`Done::ResolveDns`](crate::op::Done::ResolveDns), holding what
/// the lookup found if it succeeded and nothing otherwise, so it can be
/// reused.
pub struct AddrBuf {
    /// From `Box::into_non_null`; freed by `Box::from_non_null` exactly once, in
    /// `drop`.
    ptr: NonNull<Addrs>,
}

// SAFETY: `AddrBuf` owns its allocation exclusively, like the `Box` it
// came from; a worker writes it only while the engine owns the buffer.
unsafe impl Send for AddrBuf {}

// SAFETY: `&self` methods only read, and the caller holds the buffer
// only while no operation is in flight with it, so nothing writes it then.
unsafe impl Sync for AddrBuf {}

impl AddrBuf {
    /// How many addresses a buffer keeps. A lookup that finds more keeps
    /// the first ones, in the resolver's order, and reports the count
    /// ([`found`](Self::found)).
    pub const CAPACITY: usize = 16;

    /// Allocates an empty buffer.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::OutOfMemory`](crate::error::ErrorKind::OutOfMemory) if
    /// the allocator refuses.
    pub fn try_new() -> Result<Self, crate::error::Error> {
        let ptr = Box::into_non_null(crate::fallible::boxed(Addrs::default())?);
        Ok(Self { ptr })
    }

    const fn addrs(&self) -> &Addrs {
        // SAFETY: the allocation is live as long as `self`, and nothing
        // writes it while the caller can reach `self` (no operation is in
        // flight with it; see `RawAddrs::write`).
        unsafe { self.ptr.as_ref() }
    }

    /// The addresses the last successful lookup kept, in the resolver's
    /// order; empty after a failed or cancelled one.
    #[must_use]
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addrs().kept
    }

    /// How many addresses the last successful lookup found: more than
    /// [`addresses`](Self::addresses) holds if it found more than
    /// [`CAPACITY`](Self::CAPACITY). On Windows an address several
    /// namespace providers return is counted each time.
    #[must_use]
    pub const fn found(&self) -> usize {
        self.addrs().found
    }

    /// Whether the last lookup found more than the buffer kept.
    #[must_use]
    pub fn truncated(&self) -> bool {
        self.found() > self.addresses().len()
    }

    /// Empties the buffer, for an operation that did not succeed.
    pub(crate) fn clear(&mut self) {
        // SAFETY: as in `addrs`; `&mut self` excludes other references.
        *unsafe { self.ptr.as_mut() } = Addrs::default();
    }

    /// Where a worker writes.
    pub(crate) const fn raw(&self) -> RawAddrs {
        RawAddrs(self.ptr)
    }
}

impl Drop for AddrBuf {
    fn drop(&mut self) {
        // SAFETY: `ptr` came from `Box::into_non_null` and is reclaimed only here.
        drop(unsafe { Box::from_non_null(self.ptr) });
    }
}

impl core::fmt::Debug for AddrBuf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AddrBuf")
            .field("addresses", &self.addresses())
            .field("found", &self.found())
            .finish()
    }
}

/// An address buffer's address, as a worker (or the IOCP driver) sees it. The engine keeps the
/// [`AddrBuf`] alive and untouched until the operation's terminal event.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RawAddrs(
    #[cfg_attr(
        not(any(target_os = "linux", kqueue, windows, test)),
        expect(dead_code, reason = "only the Unix pool and IOCP resolve names")
    )]
    NonNull<Addrs>,
);

impl RawAddrs {
    /// Stores a worker's result.
    ///
    /// # Safety
    ///
    /// The operation must be in flight, and nothing else may access the
    /// buffer meanwhile.
    #[cfg(any(target_os = "linux", kqueue, windows, test))]
    pub(crate) unsafe fn write(self, value: Addrs) {
        // SAFETY: the buffer is allocated, aligned, initialised and
        // exclusively the operation's while it is in flight; assigning
        // drops the old value, which owns nothing.
        unsafe { *self.0.as_ptr() = value };
    }
}

#[cfg(test)]
#[path = "../tests/unit/portable/path.rs"]
mod tests;

/// Kani proofs over the metadata buffer's raw-pointer ownership: `cargo kani --lib` (see
/// `docs/verification.md`). Kani checks every dereference, the alignment of
/// every read and write, and that each allocation is freed at most once.
#[cfg(kani)]
#[path = "../tests/kani/portable/path.rs"]
mod proofs;
