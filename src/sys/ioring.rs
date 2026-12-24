//! Windows IoRing for positioned transfers on disk files registered with
//! [`Engine::register_for_ioring`](crate::Engine::register_for_ioring).
//!
//! IoRing refuses a handle associated with a completion port
//! (`E_INVALIDARG`), so it serves only files registered without that
//! association. A flush runs to completion inside `SubmitIoRing`, so
//! `FsSync` stays with the pool.
//!
//! The ring's completion event wakes the IOCP primary through a thread-pool
//! wait whose callback posts [`super::iocp::IORING_KEY`]; the engine thread
//! then drains only IoRing when that key arrives. The IoRing functions are
//! resolved at startup: Windows before 11 lacks them, and a static import
//! would stop the whole binary loading there.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::{self, NonNull};
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};

use windows_sys::Win32::Foundation::{FARPROC, HANDLE, HMODULE, IORING_E_SUBMISSION_QUEUE_FULL};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_WRITE_FLAGS, FILE_WRITE_FLAGS_NONE, HIORING, IORING_BUFFER_INFO, IORING_BUFFER_REF,
    IORING_BUFFER_REF_0, IORING_CAPABILITIES, IORING_CQE, IORING_CREATE_ADVISORY_FLAGS_NONE,
    IORING_CREATE_FLAGS, IORING_CREATE_REQUIRED_FLAGS_NONE, IORING_FEATURE_SET_COMPLETION_EVENT,
    IORING_HANDLE_REF, IORING_HANDLE_REF_0, IORING_OP_CANCEL, IORING_OP_CODE, IORING_OP_READ,
    IORING_OP_REGISTER_BUFFERS, IORING_OP_WRITE, IORING_REF_RAW, IORING_REF_REGISTERED,
    IORING_REGISTERED_BUFFER, IORING_SQE_FLAGS, IORING_VERSION, IOSQE_FLAGS_NONE,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleHandleW, GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::System::Threading::{
    CloseThreadpoolWait, CreateEventW, CreateThreadpoolWait, INFINITE, PTP_CALLBACK_INSTANCE,
    PTP_WAIT, SetThreadpoolWait, WaitForThreadpoolWaitCallbacks,
};
use windows_sys::core::{BOOL, HRESULT, PCWSTR};

use super::secondary::RegistrationNamespace;
use super::{
    Attachment, Driver as DriverTrait, Event, HeldDescriptor, RawBuf, Request, Start, Wait,
};
use crate::backend::Backend;
use crate::cookie::CompletionCookie;
use crate::coverage::{self, KindSet, Os};
use crate::error::{Error, ErrorKind};
use crate::op::{OwnedDescriptor, SyscallOpKind};
use crate::slab::Pinning;
use crate::slots::BySlot;

/// `S_FALSE` from `PopIoRingCompletion`: the completion queue is empty.
const S_FALSE: HRESULT = 1;
/// `FACILITY_WIN32` HRESULTs carry a Win32 code in their low 16 bits.
const FACILITY_WIN32_MASK: u32 = 0xFFFF_0000;
const FACILITY_WIN32_ERROR: u32 = 0x8007_0000;
/// The internal cookie tag on cancel entries, whose completions only
/// report whether the cancel was delivered.
const CANCEL_TAG: u8 = 1;
/// The internal cookie tag on `BuildIoRingRegisterBuffers` entries.
const REGISTER_BUFFERS_TAG: u8 = 2;

type CreateIoRingFn = unsafe extern "system" fn(
    IORING_VERSION,
    IORING_CREATE_FLAGS,
    u32,
    u32,
    *mut HIORING,
) -> HRESULT;
type CloseIoRingFn = unsafe extern "system" fn(HIORING) -> HRESULT;
type QueryCapabilitiesFn = unsafe extern "system" fn(*mut IORING_CAPABILITIES) -> HRESULT;
type IsOpSupportedFn = unsafe extern "system" fn(HIORING, IORING_OP_CODE) -> BOOL;
type SetCompletionEventFn = unsafe extern "system" fn(HIORING, HANDLE) -> HRESULT;
type BuildReadFn = unsafe extern "system" fn(
    HIORING,
    IORING_HANDLE_REF,
    IORING_BUFFER_REF,
    u32,
    u64,
    usize,
    IORING_SQE_FLAGS,
) -> HRESULT;
type BuildWriteFn = unsafe extern "system" fn(
    HIORING,
    IORING_HANDLE_REF,
    IORING_BUFFER_REF,
    u32,
    u64,
    FILE_WRITE_FLAGS,
    usize,
    IORING_SQE_FLAGS,
) -> HRESULT;
type BuildCancelFn = unsafe extern "system" fn(HIORING, IORING_HANDLE_REF, usize, usize) -> HRESULT;
type BuildRegisterBuffersFn =
    unsafe extern "system" fn(HIORING, u32, *const IORING_BUFFER_INFO, usize) -> HRESULT;
type SubmitFn = unsafe extern "system" fn(HIORING, u32, u32, *mut u32) -> HRESULT;
type PopFn = unsafe extern "system" fn(HIORING, *mut IORING_CQE) -> HRESULT;

/// The IoRing entry points this driver calls, resolved from the system.
#[derive(Debug, Clone, Copy)]
struct Api {
    create: CreateIoRingFn,
    close: CloseIoRingFn,
    query_capabilities: QueryCapabilitiesFn,
    is_op_supported: IsOpSupportedFn,
    set_completion_event: SetCompletionEventFn,
    build_read: BuildReadFn,
    build_write: Option<BuildWriteFn>,
    build_cancel: BuildCancelFn,
    build_register_buffers: Option<BuildRegisterBuffersFn>,
    submit: SubmitFn,
    pop: PopFn,
}

/// Looks `name` up in `primary`, then in `fallback`: the SDK places
/// `BuildIoRingWriteFile` in `kernel32`, the
/// rest in the IoRing API set.
fn symbol(primary: HMODULE, fallback: HMODULE, name: &core::ffi::CStr) -> FARPROC {
    // SAFETY: `primary` is a loaded module and `name` is NUL-terminated.
    let found = unsafe { GetProcAddress(primary, name.as_ptr().cast()) };
    if found.is_some() || fallback.is_null() {
        return found;
    }
    // SAFETY: `fallback` is a loaded module and `name` is NUL-terminated.
    unsafe { GetProcAddress(fallback, name.as_ptr().cast()) }
}

/// Converts a resolved address to the function type `$ty`, or returns
/// `Unsupported` from the enclosing function when it is missing.
macro_rules! required {
    ($primary:expr, $fallback:expr, $name:literal, $ty:ty) => {{
        let Some(found) = symbol($primary, $fallback, $name) else {
            return Err(Error::new(ErrorKind::Unsupported));
        };
        // SAFETY: the export named `$name` has the signature `$ty` declares,
        // as `ioringapi.h` and the `windows-sys` binding state.
        unsafe { core::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(found) }
    }};
}

/// As [`required!`], but a missing export yields `None`: writes arrived
/// after the first IoRing release.
macro_rules! optional {
    ($primary:expr, $fallback:expr, $name:literal, $ty:ty) => {{
        symbol($primary, $fallback, $name).map(|found| {
            // SAFETY: as in `required!`.
            unsafe { core::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(found) }
        })
    }};
}

impl Api {
    /// Resolves the IoRing API from `library` in `System32`. The module
    /// stays loaded for the life of the process.
    fn load(library: PCWSTR) -> Result<Self, Error> {
        // SAFETY: `library` is a NUL-terminated wide string; the search is
        // confined to `System32`.
        let module =
            unsafe { LoadLibraryExW(library, ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module.is_null() {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        // SAFETY: `kernel32` is mapped in every Win32 process.
        let kernel32 = unsafe { GetModuleHandleW(windows_sys::w!("kernel32.dll")) };
        Ok(Self {
            create: required!(module, kernel32, c"CreateIoRing", CreateIoRingFn),
            close: required!(module, kernel32, c"CloseIoRing", CloseIoRingFn),
            query_capabilities: required!(
                module,
                kernel32,
                c"QueryIoRingCapabilities",
                QueryCapabilitiesFn
            ),
            is_op_supported: required!(module, kernel32, c"IsIoRingOpSupported", IsOpSupportedFn),
            set_completion_event: required!(
                module,
                kernel32,
                c"SetIoRingCompletionEvent",
                SetCompletionEventFn
            ),
            build_read: required!(module, kernel32, c"BuildIoRingReadFile", BuildReadFn),
            build_write: optional!(module, kernel32, c"BuildIoRingWriteFile", BuildWriteFn),
            build_cancel: required!(module, kernel32, c"BuildIoRingCancelRequest", BuildCancelFn),
            build_register_buffers: optional!(
                module,
                kernel32,
                c"BuildIoRingRegisterBuffers",
                BuildRegisterBuffersFn
            ),
            submit: required!(module, kernel32, c"SubmitIoRing", SubmitFn),
            pop: required!(module, kernel32, c"PopIoRingCompletion", PopFn),
        })
    }
}

/// Maps an IoRing `HRESULT` failure to the crate's error. `FACILITY_WIN32`
/// codes classify as their Win32 error; others keep the raw `HRESULT`.
pub(crate) fn hresult_error(code: HRESULT) -> Error {
    let bits = code.cast_unsigned();
    if bits & FACILITY_WIN32_MASK == FACILITY_WIN32_ERROR {
        return Error::from_win32(bits & 0xFFFF);
    }
    Error::with_os_code(ErrorKind::Other, code)
}

/// `HRESULT_FROM_WIN32(code)` for a Win32 code below 0x10000.
pub(crate) const fn hresult_from_win32(code: u32) -> HRESULT {
    (FACILITY_WIN32_ERROR | (code & 0xFFFF)).cast_signed()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Read,
    Write,
}

#[derive(Debug)]
struct Pending {
    _descriptor: HeldDescriptor,
    handle: HANDLE,
    len: u32,
    op: Op,
    canceling: bool,
}

/// What a completion reports for one transfer.
pub(crate) fn completion_result(
    code: HRESULT,
    information: usize,
    len: u32,
    read: bool,
) -> Result<u32, Error> {
    if code < 0 {
        if read && code == hresult_from_win32(windows_sys::Win32::Foundation::ERROR_HANDLE_EOF) {
            return Ok(0);
        }
        return Err(hresult_error(code));
    }
    match u32::try_from(information) {
        Ok(bytes) if bytes <= len => Ok(bytes),
        Ok(_) | Err(_) => Err(Error::new(ErrorKind::Other)),
    }
}

/// Thread-pool wait callback: the completion event fired, so wake the
/// engine's IOCP port with [`super::iocp::IORING_KEY`]. `context` is the
/// engine's completion port handle (`&'env OwnedHandle`).
unsafe extern "system" fn on_completion(
    _instance: PTP_CALLBACK_INSTANCE,
    context: *mut c_void,
    _wait: PTP_WAIT,
    _result: u32,
) {
    // SAFETY: `context` is the `&'env OwnedHandle` the driver registered; the
    // driver waits for every callback before the borrow ends.
    let port = unsafe { &*context.cast_const().cast::<OwnedHandle>() };
    super::iocp::notify_with_key(port, super::iocp::IORING_KEY);
}

/// Slabs pinned in the ring's registered-buffer table (`BuildIoRingRegisterBuffers`).
struct RegisteredBuffers {
    infos: Vec<IORING_BUFFER_INFO>,
}

impl core::fmt::Debug for RegisteredBuffers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RegisteredBuffers")
            .field("count", &self.infos.len())
            .field("capacity", &self.infos.capacity())
            .finish()
    }
}

impl RegisteredBuffers {
    fn new(capacity: u32) -> Result<Self, Error> {
        Ok(Self { infos: crate::fallible::vec(crate::num::usize_from(capacity))? })
    }

    fn contains(&self, base: NonNull<u8>, len: u32) -> bool {
        let addr = base.as_ptr().cast::<c_void>();
        self.infos.iter().any(|info| info.Address == addr && info.Length == len)
    }

    const fn is_full(&self) -> bool {
        self.infos.len() >= self.infos.capacity()
    }

    /// The `(BufferIndex, Offset)` holding all of `buf`, if any.
    fn locate(&self, buf: RawBuf) -> Option<(u32, u32)> {
        if !buf.may_pin() {
            return None;
        }
        let start = buf.ptr.as_ptr().addr();
        let end = start.checked_add(crate::num::usize_from(buf.len))?;
        self.infos.iter().enumerate().find_map(|(index, info)| {
            let base = info.Address.addr();
            let offset = start.checked_sub(base)?;
            let limit = base.checked_add(crate::num::usize_from(info.Length))?;
            if end > limit {
                return None;
            }
            Some((u32::try_from(index).ok()?, u32::try_from(offset).ok()?))
        })
    }
}

/// Registered secondary driver. The IOCP primary owns the wait; a
/// thread-pool wait forwards the ring's completion event to it.
#[derive(Debug)]
pub(crate) struct Driver<'env> {
    api: Api,
    ring: HIORING,
    /// Leaked with the ring when teardown cannot establish quiescence.
    event: core::mem::ManuallyDrop<OwnedHandle>,
    wait: PTP_WAIT,
    _port: &'env OwnedHandle,
    kinds: KindSet,
    pending: BySlot<Pending>,
    buffers: Option<RegisteredBuffers>,
    in_flight: usize,
    limit: usize,
    /// Entries built but not yet accepted by `SubmitIoRing`.
    unsubmitted: bool,
    /// Transfers lowered to `IORING_REF_REGISTERED`, to verify the lowering in tests.
    #[cfg(all(test, not(miri)))]
    fixed_transfers: u32,
    /// Diagnostic counters for secondary-wake isolation tests.
    #[cfg(all(test, not(miri)))]
    poll_calls: u32,
    #[cfg(all(test, not(miri)))]
    empty_polls: u32,
    #[cfg(all(test, not(miri)))]
    arm_calls: u32,
}

impl<'env> Driver<'env> {
    /// Creates a ring sized for `capacity` operations (bounded by `ring_entries`
    /// when non-zero) plus one cancel each, or returns why the system cannot.
    pub(crate) fn new(
        capacity: usize,
        ring_entries: u32,
        registered_buffers: u32,
        port: &'env OwnedHandle,
    ) -> Result<Self, Error> {
        Self::with_library(
            capacity,
            ring_entries,
            registered_buffers,
            port,
            windows_sys::w!("api-ms-win-core-ioring-l1-1-0.dll"),
        )
    }

    fn with_library(
        capacity: usize,
        ring_entries: u32,
        registered_buffers: u32,
        port: &'env OwnedHandle,
        library: PCWSTR,
    ) -> Result<Self, Error> {
        if capacity == 0 || usize::BITS < u64::BITS {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        let requested = if ring_entries > 0 {
            capacity.min(crate::num::usize_from(ring_entries))
        } else {
            capacity
        };
        let api = Api::load(library)?;
        let mut caps = IORING_CAPABILITIES::default();
        // SAFETY: `caps` is writable for the call.
        let probed = unsafe { (api.query_capabilities)(&raw mut caps) };
        if probed < 0 {
            return Err(hresult_error(probed));
        }
        if caps.FeatureFlags & IORING_FEATURE_SET_COMPLETION_EVENT == 0 {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        let entries = requested.checked_mul(2).ok_or(Error::new(ErrorKind::InvalidInput))?;
        let sq = u32::try_from(entries).unwrap_or(u32::MAX).min(caps.MaxSubmissionQueueSize);
        let cq = u32::try_from(entries).unwrap_or(u32::MAX).min(caps.MaxCompletionQueueSize);
        let limit = crate::num::usize_from(sq.min(cq) / 2).min(requested);
        if limit == 0 {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        let flags = IORING_CREATE_FLAGS {
            Required: IORING_CREATE_REQUIRED_FLAGS_NONE,
            Advisory: IORING_CREATE_ADVISORY_FLAGS_NONE,
        };
        let mut ring: HIORING = ptr::null_mut();
        // SAFETY: `ring` is writable for the new handle; the sizes are
        // within the probed maxima.
        let created = unsafe { (api.create)(caps.MaxVersion, flags, sq, cq, &raw mut ring) };
        if created < 0 {
            return Err(hresult_error(created));
        }
        let mut driver = Self {
            api,
            ring,
            event: core::mem::ManuallyDrop::new(
                auto_reset_event().inspect_err(|_| close_ring(api, ring))?,
            ),
            wait: 0,
            _port: port,
            kinds: KindSet::of(&[]),
            pending: BySlot::new(capacity)?,
            buffers: None,
            in_flight: 0,
            limit,
            unsubmitted: false,
            #[cfg(all(test, not(miri)))]
            fixed_transfers: 0,
            #[cfg(all(test, not(miri)))]
            poll_calls: 0,
            #[cfg(all(test, not(miri)))]
            empty_polls: 0,
            #[cfg(all(test, not(miri)))]
            arm_calls: 0,
        };
        driver.kinds = driver.probe_kinds()?;
        if registered_buffers > 0 && driver.supports_registered_buffers() {
            driver.buffers = Some(RegisteredBuffers::new(registered_buffers)?);
        }
        // SAFETY: the ring and event are live; the ring signals the event as
        // completions arrive.
        let bound =
            unsafe { (api.set_completion_event)(ring, driver.event.as_raw_handle().cast()) };
        if bound < 0 {
            return Err(hresult_error(bound));
        }
        let context = ptr::from_ref(port).cast_mut().cast::<c_void>();
        // SAFETY: `on_completion` reads `context` as `&OwnedHandle`, which
        // outlives the wait: `Drop` waits for callbacks before closing it.
        driver.wait = unsafe { CreateThreadpoolWait(Some(on_completion), context, ptr::null()) };
        if driver.wait == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(driver)
    }

    fn probe_kinds(&self) -> Result<KindSet, Error> {
        let supported = |op| {
            // SAFETY: the ring is live.
            let supported = unsafe { (self.api.is_op_supported)(self.ring, op) };
            supported != 0
        };
        if !supported(IORING_OP_READ) || !supported(IORING_OP_CANCEL) {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        let mut kinds = KindSet::of(&[SyscallOpKind::Read, SyscallOpKind::ReadDirect]);
        if self.api.build_write.is_some() && supported(IORING_OP_WRITE) {
            kinds = kinds.union(KindSet::of(&[SyscallOpKind::Write, SyscallOpKind::WriteDirect]));
        }
        Ok(kinds)
    }

    fn supports_registered_buffers(&self) -> bool {
        if self.api.build_register_buffers.is_none() {
            return false;
        }
        // SAFETY: the ring is live.
        unsafe { (self.api.is_op_supported)(self.ring, IORING_OP_REGISTER_BUFFERS) != 0 }
    }

    /// Validates that `[base, base + len)` can be registered without modifying
    /// the ring.
    pub(crate) fn check_register_buffer(&self, base: NonNull<u8>, len: usize) -> Result<(), Error> {
        let Some(buffers) = &self.buffers else {
            return Ok(());
        };
        let length = u32::try_from(len)
            .ok()
            .filter(|&n| n > 0)
            .ok_or(Error::new(ErrorKind::InvalidInput))?;
        if buffers.contains(base, length) {
            return Ok(());
        }
        if self.in_flight > 0 || self.unsubmitted || buffers.is_full() {
            return Err(Error::new(ErrorKind::Busy));
        }
        Ok(())
    }

    /// Calls `SubmitIoRing` waiting for at least one completion.
    fn submit_wait_one(&self) -> Result<(), Error> {
        let mut submitted = 0;
        // SAFETY: `self.ring` is live; waits for at least one completion.
        let code = unsafe { (self.api.submit)(self.ring, 1, INFINITE, &raw mut submitted) };
        if code < 0 { Err(hresult_error(code)) } else { Ok(()) }
    }

    /// Submits a queued `BuildIoRingRegisterBuffers` SQE and waits for its CQE,
    /// discarding any leftover internal cancel CQEs while the ring is idle.
    fn wait_register_buffers(&self, tag: usize) -> Result<(), Error> {
        self.submit_wait_one()?;
        loop {
            let mut cqe = IORING_CQE::default();
            // SAFETY: `self.ring` is live and `cqe` is writable.
            let popped = unsafe { (self.api.pop)(self.ring, &raw mut cqe) };
            if popped == S_FALSE {
                self.submit_wait_one()?;
                continue;
            }
            if popped < 0 {
                return Err(hresult_error(popped));
            }
            if cqe.UserData != tag {
                continue;
            }
            return if cqe.ResultCode < 0 { Err(hresult_error(cqe.ResultCode)) } else { Ok(()) };
        }
    }

    /// Registers `[base, base + len)` with `BuildIoRingRegisterBuffers`,
    /// replacing the ring's table with all registered slabs. Registering the
    /// same range again changes nothing.
    ///
    /// Refuses with [`ErrorKind::Busy`] before submitting if any IoRing
    /// transfer is in flight (replacing the table would risk stale indices) or
    /// the configured buffer table is full.
    pub(crate) fn register_buffer(
        &mut self,
        base: NonNull<u8>,
        len: usize,
    ) -> Result<Pinning, Error> {
        let Some(register_fn) = self.api.build_register_buffers else {
            return Ok(Pinning::Unpinned);
        };
        let Some(buffers) = &mut self.buffers else {
            return Ok(Pinning::Unpinned);
        };
        let length = u32::try_from(len)
            .ok()
            .filter(|&n| n > 0)
            .ok_or(Error::new(ErrorKind::InvalidInput))?;
        if buffers.contains(base, length) {
            return Ok(Pinning::Pinned);
        }
        if self.in_flight > 0 || self.unsubmitted || buffers.is_full() {
            return Err(Error::new(ErrorKind::Busy));
        }
        let Ok(tag) = usize::try_from(CompletionCookie::internal(REGISTER_BUFFERS_TAG).raw_value())
        else {
            return Err(Error::new(ErrorKind::Unsupported));
        };
        // Drain any leftover internal cancel CQEs while the ring is quiescent.
        loop {
            let mut stale = IORING_CQE::default();
            // SAFETY: the ring is live and `stale` is writable.
            let popped = unsafe { (self.api.pop)(self.ring, &raw mut stale) };
            if popped == S_FALSE || popped < 0 {
                break;
            }
        }
        buffers
            .infos
            .push(IORING_BUFFER_INFO { Address: base.as_ptr().cast::<c_void>(), Length: length });
        let Ok(count) = u32::try_from(buffers.infos.len()) else {
            buffers.infos.pop();
            return Err(Error::new(ErrorKind::Busy));
        };
        // SAFETY: `self.ring` is live, every slab in `buffers.infos` is
        // borrowed for the engine's lifetime, and `self.in_flight == 0` so no
        // transfer is referencing the previous table.
        let built = unsafe { register_fn(self.ring, count, buffers.infos.as_ptr(), tag) };
        if built < 0 {
            buffers.infos.pop();
            return Err(if built == IORING_E_SUBMISSION_QUEUE_FULL {
                Error::with_os_code(ErrorKind::Busy, built)
            } else {
                hresult_error(built)
            });
        }
        if let Err(error) = self.wait_register_buffers(tag) {
            if let Some(buffers) = &mut self.buffers {
                buffers.infos.pop();
            }
            return Err(error);
        }
        Ok(Pinning::Pinned)
    }

    /// Whether the ring has unsubmitted SQEs that must be flushed even without
    /// a completion wakeup.
    pub(crate) const fn needs_poll(&self) -> bool {
        self.unsubmitted
    }

    #[cfg(all(test, not(miri)))]
    pub(crate) const fn fixed_transfers(&self) -> u32 {
        self.fixed_transfers
    }

    #[cfg(all(test, not(miri)))]
    pub(crate) const fn wake_stats(&self) -> (u32, u32, u32) {
        (self.poll_calls, self.empty_polls, self.arm_calls)
    }

    /// Records overlapped disk files left unassociated with the port.
    /// Synchronous handles are declined: IoRing finishes their transfers
    /// inside `SubmitIoRing`, blocking the engine thread.
    pub(crate) fn register_file(
        descriptor: &OwnedDescriptor,
        attachment: Attachment,
        namespace: &mut RegistrationNamespace,
    ) {
        if Self::eligible(descriptor, attachment) {
            namespace.record_registered(Backend::WinIoRing);
        } else {
            namespace.record_declined(Backend::WinIoRing);
        }
    }

    /// Whether IoRing can serve `descriptor` with this attachment.
    pub(crate) fn eligible(descriptor: &OwnedDescriptor, attachment: Attachment) -> bool {
        let handle = descriptor.as_handle();
        attachment == Attachment::Plain
            && super::windows::is_synchronous(handle.as_raw_handle()) == Some(false)
            && super::windows::is_disk(handle).unwrap_or(false)
    }

    pub(crate) fn unregister_file(namespace: &mut RegistrationNamespace) {
        namespace.clear(Backend::WinIoRing);
    }

    /// Arms the thread-pool wait on the completion event. Setting it again
    /// replaces the previous wait; an event set meanwhile fires at once.
    fn arm(&mut self) {
        #[cfg(all(test, not(miri)))]
        {
            self.arm_calls = self.arm_calls.saturating_add(1);
        }
        // SAFETY: the wait and event are live until `Drop`.
        unsafe { SetThreadpoolWait(self.wait, self.event.as_raw_handle().cast(), ptr::null()) };
    }

    /// Submits every built entry. A failure leaves them queued in the ring
    /// for the next `poll`.
    fn flush_submissions(&mut self) -> Result<(), Error> {
        let mut submitted = 0;
        // SAFETY: the ring is live; no wait is requested.
        let code = unsafe { (self.api.submit)(self.ring, 0, 0, &raw mut submitted) };
        self.unsubmitted = code < 0;
        if code < 0 { Err(hresult_error(code)) } else { Ok(()) }
    }

    fn submit(
        &mut self,
        cookie: CompletionCookie,
        target: super::Target<'_>,
        buf: RawBuf,
        offset: u64,
        op: Op,
    ) -> Start {
        let Ok(user_data) = usize::try_from(cookie.raw_value()) else {
            return Start::Declined;
        };
        let Some(in_flight) = self.in_flight.checked_add(1).filter(|n| *n <= self.limit) else {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        };
        let descriptor = match target.persist() {
            Ok(descriptor) => descriptor,
            Err(error) => return Start::Rejected(error),
        };
        let handle: HANDLE = target.descriptor.as_raw_handle().cast();
        let file = IORING_HANDLE_REF {
            Kind: IORING_REF_RAW,
            Handle: IORING_HANDLE_REF_0 { Handle: handle },
        };
        let len = buf.len;
        let (data, fixed) = match self.buffers.as_ref().and_then(|buffers| buffers.locate(buf)) {
            Some((index, offset)) => (
                IORING_BUFFER_REF {
                    Kind: IORING_REF_REGISTERED,
                    Buffer: IORING_BUFFER_REF_0 {
                        IndexAndOffset: IORING_REGISTERED_BUFFER {
                            BufferIndex: index,
                            Offset: offset,
                        },
                    },
                },
                true,
            ),
            None => (
                IORING_BUFFER_REF {
                    Kind: IORING_REF_RAW,
                    Buffer: IORING_BUFFER_REF_0 { Address: buf.ptr.as_ptr().cast() },
                },
                false,
            ),
        };
        let pending = Pending { _descriptor: descriptor, handle, len, op, canceling: false };
        if self.pending.insert(cookie, pending).is_err() {
            return Start::Rejected(Error::new(ErrorKind::Busy));
        }
        let built = match op {
            // SAFETY: the handle and buffer stay held by the engine slot
            // until this entry's completion is popped.
            Op::Read => unsafe {
                (self.api.build_read)(
                    self.ring,
                    file,
                    data,
                    len,
                    offset,
                    user_data,
                    IOSQE_FLAGS_NONE,
                )
            },
            Op::Write => {
                let Some(build) = self.api.build_write else {
                    self.pending.remove(cookie);
                    return Start::Declined;
                };
                // SAFETY: as for reads, with an initialized source buffer.
                unsafe {
                    build(
                        self.ring,
                        file,
                        data,
                        len,
                        offset,
                        FILE_WRITE_FLAGS_NONE,
                        user_data,
                        IOSQE_FLAGS_NONE,
                    )
                }
            }
        };
        if built < 0 {
            self.pending.remove(cookie);
            return Start::Rejected(if built == IORING_E_SUBMISSION_QUEUE_FULL {
                Error::with_os_code(ErrorKind::Busy, built)
            } else {
                hresult_error(built)
            });
        }
        // Built entries run once submitted, so from here the operation is
        // accepted; a failed submit is retried by `poll`.
        #[cfg(all(test, not(miri)))]
        if fixed {
            self.fixed_transfers = self.fixed_transfers.saturating_add(1);
        }
        #[cfg(not(all(test, not(miri))))]
        let _ = fixed;
        self.in_flight = in_flight;
        _ = self.flush_submissions();
        if self.in_flight == 1 {
            self.arm();
        }
        Start::Accepted
    }

    fn complete(&mut self, cqe: &IORING_CQE) -> Option<Event> {
        let cookie = CompletionCookie::new_with_raw_value(u64::try_from(cqe.UserData).ok()?);
        if cookie.is_internal() {
            return None;
        }
        let pending = self.pending.remove(cookie)?;
        self.in_flight = self.in_flight.checked_sub(1)?;
        let result =
            completion_result(cqe.ResultCode, cqe.Information, pending.len, pending.op == Op::Read);
        Some(Event::new(cookie, result))
    }

    fn drain(&mut self, out: &mut VecDeque<Event>) -> Result<(), Error> {
        loop {
            let mut cqe = IORING_CQE::default();
            // SAFETY: the ring is live and `cqe` is writable.
            let code = unsafe { (self.api.pop)(self.ring, &raw mut cqe) };
            if code == S_FALSE {
                return Ok(());
            }
            if code < 0 {
                return Err(hresult_error(code));
            }
            if let Some(event) = self.complete(&cqe) {
                out.push_back(event);
            }
        }
    }
}

fn auto_reset_event() -> Result<OwnedHandle, Error> {
    // SAFETY: an unnamed auto-reset event, initially unsignaled.
    let event = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };
    if event.is_null() {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: `CreateEventW` returned a new handle this function owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(event.cast()) })
}

fn close_ring(api: Api, ring: HIORING) {
    // SAFETY: `ring` came from `CreateIoRing` and has no entries in flight.
    unsafe { (api.close)(ring) };
}

impl DriverTrait for Driver<'_> {
    fn backend(&self) -> Backend {
        Backend::WinIoRing
    }

    fn supports(&self, kind: SyscallOpKind) -> bool {
        coverage::native(Backend::WinIoRing, Os::Windows).contains(kind)
            && self.kinds.contains(kind)
    }

    fn start(&mut self, cookie: CompletionCookie, request: &Request<'_>) -> Start {
        let (target, buf, offset, op) = match *request {
            Request::Read { target, buf, offset: Some(offset) }
            | Request::ReadDirect { target, buf, offset } => (target, buf, offset, Op::Read),
            Request::Write { target, buf, offset: Some(offset) }
            | Request::WriteDirect { target, buf, offset } => (target, buf, offset, Op::Write),
            #[cfg(feature = "crypto")]
            Request::Crypto(_) => return Start::Declined,
            #[cfg(feature = "compression")]
            Request::Compression(_) => return Start::Declined,
            #[cfg(feature = "checksum")]
            Request::Checksum(_) => return Start::Declined,
            #[cfg(any(feature = "compression", feature = "checksum", feature = "crypto"))]
            Request::Transform(_) => return Start::Declined,
            Request::Read { offset: None, .. }
            | Request::Write { offset: None, .. }
            | Request::FsSync { .. }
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
            #[cfg(charon_hazmat)]
            Request::DeviceIoControl { .. } => return Start::Declined,
        };
        let Some(file) = target.registered else {
            return Start::Declined;
        };
        // Rechecked here: IoRing fails every transfer on a port-associated handle.
        if file.attachment != Attachment::Plain || !file.secondary.is_registered(Backend::WinIoRing)
        {
            return Start::Declined;
        }
        self.submit(cookie, target, buf, offset, op)
    }

    fn cancel(&mut self, cookie: CompletionCookie) {
        let Some(pending) = self.pending.get_mut(cookie) else {
            return;
        };
        if pending.canceling {
            return;
        }
        let (Ok(victim), Ok(tag)) = (
            usize::try_from(cookie.raw_value()),
            usize::try_from(CompletionCookie::internal(CANCEL_TAG).raw_value()),
        ) else {
            return;
        };
        let file = IORING_HANDLE_REF {
            Kind: IORING_REF_RAW,
            Handle: IORING_HANDLE_REF_0 { Handle: pending.handle },
        };
        // SAFETY: the ring is live and `victim` names an entry in flight on
        // `file`. The ring has room: it holds two entries per operation.
        let built = unsafe { (self.api.build_cancel)(self.ring, file, victim, tag) };
        if built < 0 {
            // The operation still ends with its own completion.
            return;
        }
        pending.canceling = true;
        _ = self.flush_submissions();
    }

    fn poll(&mut self, out: &mut VecDeque<Event>, _wait: Wait) -> Result<(), Error> {
        #[cfg(all(test, not(miri)))]
        let before = out.len();
        #[cfg(all(test, not(miri)))]
        {
            self.poll_calls = self.poll_calls.saturating_add(1);
        }
        let submitted = if self.unsubmitted { self.flush_submissions() } else { Ok(()) };
        let drained = self.drain(out);
        #[cfg(all(test, not(miri)))]
        if out.len() == before {
            self.empty_polls = self.empty_polls.saturating_add(1);
        }
        if self.in_flight > 0 {
            self.arm();
        }
        drained.and(submitted)
    }
}

impl Drop for Driver<'_> {
    fn drop(&mut self) {
        if self.wait != 0 {
            // SAFETY: the wait is live. Disarm it, wait for any callback
            // already running (which reads the notifier), then close it.
            unsafe {
                SetThreadpoolWait(self.wait, ptr::null_mut(), ptr::null());
            }
            // SAFETY: as above; `TRUE` cancels queued callbacks first.
            unsafe { WaitForThreadpoolWaitCallbacks(self.wait, 1) };
            // SAFETY: no callback runs or can be queued any more.
            unsafe { CloseThreadpoolWait(self.wait) };
        }
        if self.in_flight > 0 {
            // Engine teardown drains every operation first. If it could not,
            // the kernel may still write through a buffer or handle: leak the
            // ring, its event and the held descriptors.
            self.pending.leak();
            return;
        }
        close_ring(self.api, self.ring);
        // SAFETY: the ring that signalled it is closed, and `event` is not
        // used again.
        unsafe { core::mem::ManuallyDrop::drop(&mut self.event) };
    }
}

#[cfg(test)]
#[path = "../../tests/unit/windows/sys/ioring.rs"]
mod tests;
