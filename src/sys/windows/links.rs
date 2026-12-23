//! Creating symbolic links on Windows.
//!
//! NT has no call for it: a new empty entry is made and then turned into a
//! link (`FSCTL_SET_REPARSE_POINT`). Nobody else can open the entry in
//! between, so none reads it as an empty file.

use core::ffi::CStr;
use core::ptr;
use std::os::windows::io::{
    AsHandle as _, AsRawHandle as _, BorrowedHandle, FromRawHandle as _, OwnedHandle,
};

use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
    FILE_SYNCHRONOUS_IO_NONALERT, SYMLINK_FLAG_RELATIVE,
};
use windows_sys::Wdk::System::SystemServices::SE_CREATE_SYMBOLIC_LINK_PRIVILEGE;
use windows_sys::Win32::Foundation::LUID;
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, ImpersonateSelf, LUID_AND_ATTRIBUTES, RevertToSelf,
    SE_PRIVILEGE_ENABLED, SecurityImpersonation, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_WRITE_ATTRIBUTES,
    GetFinalPathNameByHandleW, SYNCHRONIZE, VOLUME_NAME_NT,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;
use windows_sys::Win32::System::SystemServices::IO_REPARSE_TAG_SYMLINK;
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

use crate::error::{Error, ErrorKind};
use crate::sys::Moved;

/// A backslash.
const SEPARATOR: u16 = 0x5c;
/// The longest path NT names, in UTF-16 units.
const MAX_PATH_UNITS: usize = 32_767;

/// The fixed part of `REPARSE_DATA_BUFFER` for a symbolic link (`ntifs.h`).
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod)]
struct LinkHeader {
    tag: u32,
    data_len: u16,
    reserved: u16,
    substitute_offset: u16,
    substitute_len: u16,
    print_offset: u16,
    print_len: u16,
    flags: u32,
}

const _: () = assert!(size_of::<LinkHeader>() == 20);
/// The part of the header `data_len` does not count.
const UNCOUNTED: usize = core::mem::offset_of!(LinkHeader, substitute_offset);
/// `MAXIMUM_REPARSE_DATA_BUFFER_SIZE` holds the target twice.
const MAX_TARGET_UNITS: usize = (16 * 1024 - size_of::<LinkHeader>()) / 4;

const fn invalid() -> Error {
    Error::new(ErrorKind::InvalidInput)
}

/// The parts of a relative target. Windows takes either separator.
fn parts(target: &str) -> impl Iterator<Item = &str> {
    target.split(['/', '\\'])
}

/// The text of `target` as units, separated the way NT stores it.
fn units(target: &str) -> impl Iterator<Item = u16> {
    target.encode_utf16().map(|unit| if unit == u16::from(b'/') { SEPARATOR } else { unit })
}

/// Takes only a relative target of plain names, `.` and `..`.
///
/// # Errors
///
/// [`ErrorKind::Unsupported`] for a target from a root or a drive,
/// [`ErrorKind::InvalidInput`] for anything else that names no entry.
pub(crate) fn validate_target(target: &CStr) -> Result<&str, Error> {
    let target = target.to_str().map_err(|_| invalid())?;
    if target.starts_with(['/', '\\']) || target.contains(':') {
        return Err(Error::new(ErrorKind::Unsupported));
    }
    if units(target).count() > MAX_TARGET_UNITS {
        return Err(invalid());
    }
    for part in parts(target) {
        if !matches!(part, "." | "..") {
            super::check_name(part)?;
        }
    }
    Ok(target)
}

/// The reparse record of a relative link to `target`.
fn record(target: &str) -> Result<Vec<u8>, Error> {
    let text_len = units(target).count().checked_mul(2).ok_or_else(invalid)?;
    let both_len = text_len.checked_mul(2).ok_or_else(invalid)?;
    let len = size_of::<LinkHeader>().checked_add(both_len).ok_or_else(invalid)?;
    let short = |len: usize| u16::try_from(len).map_err(|_| invalid());
    let header = LinkHeader {
        tag: IO_REPARSE_TAG_SYMLINK,
        data_len: short(len.saturating_sub(UNCOUNTED))?,
        reserved: 0,
        substitute_offset: 0,
        substitute_len: short(text_len)?,
        print_offset: short(text_len)?,
        print_len: short(text_len)?,
        flags: SYMLINK_FLAG_RELATIVE,
    };
    let mut bytes = crate::fallible::vec(len)?;
    bytes.extend_from_slice(bytemuck::bytes_of(&header));
    // The name to follow, then the name to show.
    for unit in units(target).chain(units(target)) {
        bytes.extend_from_slice(&unit.to_ne_bytes());
    }
    Ok(bytes)
}

/// The path NT has for `directory` now, under its volume's device.
fn path_of(directory: BorrowedHandle<'_>, spare: usize) -> Result<Vec<u16>, Error> {
    let mut path = crate::fallible::vec(MAX_PATH_UNITS.saturating_add(spare))?;
    path.resize(MAX_PATH_UNITS, 0);
    let room = u32::try_from(path.len()).map_err(|_| invalid())?;
    // SAFETY: the handle is live and `path` is writable for `room` units.
    let len = unsafe {
        GetFinalPathNameByHandleW(
            directory.as_raw_handle(),
            path.as_mut_ptr(),
            room,
            VOLUME_NAME_NT,
        )
    };
    let len = crate::num::usize_from(len);
    if len == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // A longer path reports the length it needs.
    if len >= path.len() {
        return Err(invalid());
    }
    path.truncate(len);
    Ok(path)
}

/// Whether `target`, seen from `directory`, is a directory or a link to one.
/// Nothing there counts as a file. No link on the way is followed.
fn leads_to_directory(directory: BorrowedHandle<'_>, target: &str) -> Result<bool, Error> {
    // Each part needs a separator, and `target` has all but the first.
    let spare = units(target).count().saturating_add(1);
    let mut path = path_of(directory, spare)?;
    // `\Device\VOLUME` is the root.
    let separators = path.iter().enumerate().filter(|&(_, &unit)| unit == SEPARATOR);
    let root = separators.map(|(index, _)| index).nth(2).unwrap_or(path.len());
    if path.last() == Some(&SEPARATOR) {
        path.pop();
    }
    // NT takes no `..` in a name. It resolves the text of a link this way too.
    for part in parts(target) {
        match part {
            "." => {}
            ".." => {
                let parent = path.iter().rposition(|&unit| unit == SEPARATOR);
                let parent = parent.filter(|&parent| parent >= root).ok_or_else(invalid)?;
                path.truncate(parent);
            }
            name => {
                path.push(SEPARATOR);
                path.extend(name.encode_utf16());
            }
        }
    }
    if path.len() <= root {
        return Ok(true);
    }
    let opened = super::open_named(
        None,
        &mut path,
        FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_OPEN,
        FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
        super::Opening::SHARED,
    );
    match opened {
        Ok(handle) => {
            let stat = super::query_win_stat(handle.as_handle())?;
            Ok(stat.file_attributes & FILE_ATTRIBUTE_DIRECTORY != 0)
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Turns the new entry `handle` into a link.
fn set_link(handle: BorrowedHandle<'_>, record: &[u8]) -> Result<(), Error> {
    let len = u32::try_from(record.len()).map_err(|_| invalid())?;
    let mut returned = 0;
    // SAFETY: the synchronous handle is live, `record` is readable for `len`
    // bytes, and the call returns no data.
    let done = unsafe {
        DeviceIoControl(
            handle.as_raw_handle(),
            FSCTL_SET_REPARSE_POINT,
            record.as_ptr().cast(),
            len,
            ptr::null_mut(),
            0,
            &raw mut returned,
            ptr::null_mut(),
        )
    };
    if done == 0 { Err(std::io::Error::last_os_error().into()) } else { Ok(()) }
}

/// This thread's own copy of the process token, until dropped.
struct Impersonation;

impl Impersonation {
    fn new() -> Result<Self, Error> {
        // SAFETY: affects only the calling thread, which drops the guard.
        if unsafe { ImpersonateSelf(SecurityImpersonation) } == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(Self)
    }
}

impl Drop for Impersonation {
    fn drop(&mut self) {
        // A failure leaves the copy in place, which stands for the same user.
        // SAFETY: ends the impersonation `new` began on this thread.
        unsafe { RevertToSelf() };
    }
}

/// Enables the privilege for links, which an administrator can hold disabled,
/// in this thread's copy of the token. Without it the kernel refuses the link.
fn enable_privilege() -> Result<Impersonation, Error> {
    let impersonation = Impersonation::new()?;
    let mut token = ptr::null_mut();
    // SAFETY: takes no input and returns a pseudo handle.
    let thread = unsafe { GetCurrentThread() };
    // SAFETY: the pseudo handle names this thread and `token` is writable.
    let opened = unsafe { OpenThreadToken(thread, TOKEN_ADJUST_PRIVILEGES, 1, &raw mut token) };
    if opened == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: a successful call returned a new owned handle.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let privileges = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: LUID { LowPart: SE_CREATE_SYMBOLIC_LINK_PRIVILEGE.cast_unsigned(), HighPart: 0 },
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    // SAFETY: the token is live, `privileges` holds the one it counts, and no
    // previous state is asked for.
    let adjusted = unsafe {
        AdjustTokenPrivileges(
            token.as_raw_handle(),
            0,
            &raw const privileges,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if adjusted == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // Success also covers a token that lacks the privilege.
    Ok(impersonation)
}

/// Creates the symbolic link `directory/link` to the relative `target`, and
/// tells what a failure left behind.
pub(crate) fn symlink_at(
    target: &CStr,
    directory: BorrowedHandle<'_>,
    link: &CStr,
) -> (Result<(), Error>, Moved) {
    let created = validate_target(target).and_then(|target| {
        let kind = if leads_to_directory(directory, target)? {
            FILE_DIRECTORY_FILE
        } else {
            FILE_NON_DIRECTORY_FILE
        };
        let record = record(target)?;
        // The kernel wants it held from the open on.
        let privilege = enable_privilege()?;
        let entry = super::open_child_mode(
            directory,
            link,
            DELETE | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,
            FILE_CREATE,
            kind | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            super::Opening::EXCLUSIVE,
        )?;
        Ok((entry, record, privilege))
    });
    let (entry, record, _privilege) = match created {
        Ok(created) => created,
        Err(error) => return (Err(error), Moved::Nothing),
    };
    let entry = entry.as_handle();
    let result = set_link(entry, &record);
    let left = if result.is_err() && super::delete(entry).is_err() {
        Moved::Unknown
    } else {
        Moved::Nothing
    };
    (result, left)
}
