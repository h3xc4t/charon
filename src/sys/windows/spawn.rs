//! Starts [`ChildCommand`](crate::process::ChildCommand)s with
//! `CreateProcessW` on a pool worker.

use alloc::vec::Vec;
use core::ptr;
use std::os::windows::io::{AsHandle as _, AsRawHandle as _, FromRawHandle as _, OwnedHandle};

use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE};
use windows_sys::Win32::Globalization::{
    CSTR_EQUAL, CSTR_GREATER_THAN, CSTR_LESS_THAN, CompareStringOrdinal,
};
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess, InitializeProcThreadAttributeList,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_JOB_LIST, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    UpdateProcThreadAttribute,
};

use super::{check, last_error};
use crate::error::{Error, ErrorKind};
use crate::op::OwnedDescriptor;
use crate::process_ops::ChildHandle;
use crate::spawn::Parts;

/// Starts `parts`.
///
/// # Errors
///
/// The system's error for a handle or the program. No child is left.
pub(crate) fn spawn(parts: &Parts) -> Result<ChildHandle, Error> {
    let program = utf8(parts.program.as_c_str())?;
    let application = wide(program)?;
    let directory =
        parts.current_dir.as_ref().map(|dir| wide(utf8(dir.as_c_str())?)).transpose()?;
    let mut line = command_line(program, &parts.args)?;
    let mut environment = crate::fallible::vec(parts.env.len().saturating_add(2))?;
    environment.extend_from_slice(&parts.env);
    // The block ends in an empty string; an empty block is two NULs.
    environment.extend([0_u16, 0]);

    let [input, output, errors] = &parts.stdio;
    let stdio = [standard(input.as_ref())?, standard(output.as_ref())?, standard(errors.as_ref())?];
    let handles: [HANDLE; 3] =
        stdio.each_ref().map(std::os::windows::io::AsRawHandle::as_raw_handle);
    let job = parts.group.as_ref().map(std::os::windows::io::AsRawHandle::as_raw_handle);
    let attributes = Attributes::new(&handles, job.as_slice())?;

    let mut startup = STARTUPINFOEXW { lpAttributeList: attributes.list, ..Default::default() };
    startup.StartupInfo.cb = crate::num::size_u32::<STARTUPINFOEXW>();
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    [
        startup.StartupInfo.hStdInput,
        startup.StartupInfo.hStdOutput,
        startup.StartupInfo.hStdError,
    ] = handles;
    let mut process = PROCESS_INFORMATION::default();
    // SAFETY: every string ends in NUL and every pointer is live for the
    // call; `line` is writable, as the call requires. The handles are
    // inheritable and only they are inherited (`attributes`).
    check(unsafe {
        CreateProcessW(
            application.as_ptr(),
            line.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
            environment.as_ptr().cast(),
            directory.as_ref().map_or(ptr::null(), Vec::as_ptr),
            (&raw const startup).cast(),
            &raw mut process,
        )
    })
    .map_err(Error::from_win32)?;
    // SAFETY: the call succeeded and returned two new handles.
    drop(unsafe { OwnedHandle::from_raw_handle(process.hThread) });
    // SAFETY: as above.
    let handle = unsafe { OwnedHandle::from_raw_handle(process.hProcess) };
    Ok(ChildHandle::spawned(process.dwProcessId, handle))
}

fn utf8(path: &core::ffi::CStr) -> Result<&str, Error> {
    path.to_str().map_err(|_| Error::new(ErrorKind::InvalidInput))
}

/// `text` in UTF-16, ending in NUL.
fn wide(text: &str) -> Result<Vec<u16>, Error> {
    let mut out = crate::fallible::vec(text.len().saturating_add(1))?;
    out.extend(text.encode_utf16().chain([0]));
    Ok(out)
}

/// The quoted program, then `args`, which are quoted already, then NUL. The
/// engine refused a program that holds a quotation mark.
fn command_line(program: &str, args: &[u16]) -> Result<Vec<u16>, Error> {
    let quote = u16::from(b'"');
    let len = program.len().saturating_add(args.len()).saturating_add(3);
    let mut line = crate::fallible::vec(len)?;
    line.push(quote);
    line.extend(program.encode_utf16());
    line.push(quote);
    line.extend_from_slice(args);
    line.push(0);
    Ok(line)
}

/// An inheritable duplicate of `descriptor`, or of the null device. Each is
/// a handle of its own, as the inheritance list must not repeat one.
///
/// Another thread that starts a process with every inheritable handle, and
/// no list, at the same moment leaks these into that process.
fn standard(descriptor: Option<&OwnedDescriptor>) -> Result<OwnedHandle, Error> {
    let null;
    let source = if let Some(descriptor) = descriptor {
        descriptor.as_handle()
    } else {
        null = std::fs::File::options().read(true).write(true).open("NUL")?;
        null.as_handle()
    };
    let mut duplicate: HANDLE = ptr::null_mut();
    // SAFETY: this process's pseudo-handle needs no closing.
    let this = unsafe { GetCurrentProcess() };
    // SAFETY: `source` is a live handle of this process, and `duplicate` is
    // writable storage.
    check(unsafe {
        DuplicateHandle(
            this,
            source.as_raw_handle(),
            this,
            &raw mut duplicate,
            0,
            1,
            DUPLICATE_SAME_ACCESS,
        )
    })
    .map_err(Error::from_win32)?;
    // SAFETY: the call succeeded and returned a new handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(duplicate) })
}

/// An attribute list that limits inheritance to some handles and may name a
/// job object.
struct Attributes<'a> {
    list: LPPROC_THREAD_ATTRIBUTE_LIST,
    /// Where `list` points; `u64` for its alignment.
    _storage: Vec<u64>,
    /// The system reads the handles when the process starts.
    _handles: core::marker::PhantomData<&'a [HANDLE]>,
}

impl<'a> Attributes<'a> {
    /// `inherited` are the handles to inherit, `jobs` the job to start in.
    fn new(inherited: &'a [HANDLE], jobs: &'a [HANDLE]) -> Result<Self, Error> {
        const ROOM: u32 = 2;
        let mut size = 0_usize;
        // SAFETY: a null list only asks for the size; the call then fails.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), ROOM, 0, &raw mut size) };
        if size == 0 {
            return Err(Error::from_win32(last_error()));
        }
        let mut storage = crate::fallible::vec::<u64>(size.div_ceil(size_of::<u64>()))?;
        let list: LPPROC_THREAD_ATTRIBUTE_LIST = storage.as_mut_ptr().cast();
        // SAFETY: `storage` has room for `size` bytes.
        check(unsafe { InitializeProcThreadAttributeList(list, ROOM, 0, &raw mut size) })
            .map_err(Error::from_win32)?;
        let attributes = Self { list, _storage: storage, _handles: core::marker::PhantomData };
        for (attribute, handles) in
            [(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited), (PROC_THREAD_ATTRIBUTE_JOB_LIST, jobs)]
        {
            if handles.is_empty() {
                continue;
            }
            // SAFETY: the list is initialised with room for both attributes,
            // and the borrowed handles outlive it.
            check(unsafe {
                UpdateProcThreadAttribute(
                    list,
                    0,
                    crate::num::usize_from(attribute),
                    handles.as_ptr().cast(),
                    size_of_val(handles),
                    ptr::null_mut(),
                    ptr::null(),
                )
            })
            .map_err(Error::from_win32)?;
        }
        Ok(attributes)
    }
}

impl Drop for Attributes<'_> {
    fn drop(&mut self) {
        // SAFETY: initialised in `new`, and its storage is still live.
        unsafe { DeleteProcThreadAttributeList(self.list) };
    }
}

/// The system's order for the names of environment variables.
pub(crate) fn compare_ignoring_case(left: &[u16], right: &[u16]) -> core::cmp::Ordering {
    let (Ok(left_len), Ok(right_len)) = (i32::try_from(left.len()), i32::try_from(right.len()))
    else {
        return left.cmp(right);
    };
    // SAFETY: both strings are live for the lengths given.
    match unsafe { CompareStringOrdinal(left.as_ptr(), left_len, right.as_ptr(), right_len, 1) } {
        CSTR_LESS_THAN => core::cmp::Ordering::Less,
        CSTR_EQUAL => core::cmp::Ordering::Equal,
        CSTR_GREATER_THAN => core::cmp::Ordering::Greater,
        // Only for invalid arguments.
        _ => left.cmp(right),
    }
}
