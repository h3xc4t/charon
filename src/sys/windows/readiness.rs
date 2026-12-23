//! Socket readiness posted to a completion port
//! (`ProcessSocketNotifications`, Windows 11 and Windows Server 2022).
//!
//! A socket has one registration at most. It fires once, then stays disabled
//! until it is removed, and the packet of its removal is the last one that
//! names its key.
#![allow(unsafe_code, reason = "a Winsock call looked up at run time")]

use core::ptr;
use std::os::windows::io::{AsRawHandle as _, BorrowedHandle};

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE, HMODULE};
use windows_sys::Win32::Networking::WinSock::{
    SOCK_NOTIFY_EVENT_ERR, SOCK_NOTIFY_EVENT_HANGUP, SOCK_NOTIFY_EVENT_IN, SOCK_NOTIFY_EVENT_OUT,
    SOCK_NOTIFY_EVENT_REMOVE, SOCK_NOTIFY_OP_ENABLE, SOCK_NOTIFY_OP_REMOVE,
    SOCK_NOTIFY_REGISTER_EVENT_HANGUP, SOCK_NOTIFY_REGISTER_EVENT_IN,
    SOCK_NOTIFY_REGISTER_EVENT_OUT, SOCK_NOTIFY_REGISTRATION, SOCK_NOTIFY_TRIGGER_LEVEL,
    SOCK_NOTIFY_TRIGGER_ONESHOT,
};
use windows_sys::Win32::System::IO::OVERLAPPED_ENTRY;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

use crate::error::Error;
use crate::op::{PollEvents, PollInterest};

type ProcessSocketNotificationsFn = unsafe extern "system" fn(
    HANDLE,
    u32,
    *mut SOCK_NOTIFY_REGISTRATION,
    u32,
    u32,
    *mut OVERLAPPED_ENTRY,
    *mut u32,
) -> u32;

/// The call, where the system has it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Notifications(ProcessSocketNotificationsFn);

/// What one packet says about a registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Notice {
    /// The socket is ready; the registration is disabled.
    Ready(PollEvents),
    /// The registration is gone, and its key is free.
    Removed,
}

impl Notifications {
    /// `None` before Windows 11 and Windows Server 2022.
    pub(crate) fn get() -> Option<Self> {
        // SAFETY: the name is NUL-terminated. The engine holds Winsock, which
        // keeps the module mapped.
        let module: HMODULE = unsafe { GetModuleHandleW(windows_sys::w!("ws2_32.dll")) };
        if module.is_null() {
            return None;
        }
        // SAFETY: `module` is loaded and the name is NUL-terminated.
        let found =
            unsafe { GetProcAddress(module, c"ProcessSocketNotifications".as_ptr().cast()) }?;
        // SAFETY: the export has this signature, as `winsock2.h` and the
        // `windows-sys` binding state.
        Some(Self(unsafe {
            core::mem::transmute::<unsafe extern "system" fn() -> isize, ProcessSocketNotificationsFn>(
                found,
            )
        }))
    }

    /// Asks for one packet with `key` on `port` once `socket` is ready.
    /// Reading includes the peer's close, which `poll` calls readable.
    ///
    /// # Errors
    ///
    /// The system's error, `WSAEINVAL` for a handle that is no socket or a
    /// socket registered with another port.
    pub(crate) fn register(
        self,
        port: BorrowedHandle<'_>,
        socket: BorrowedHandle<'_>,
        key: usize,
        interest: PollInterest,
    ) -> Result<(), Error> {
        let read = SOCK_NOTIFY_REGISTER_EVENT_IN | SOCK_NOTIFY_REGISTER_EVENT_HANGUP;
        let read = if interest.contains(PollInterest::IN) { read } else { 0 };
        let write =
            if interest.contains(PollInterest::OUT) { SOCK_NOTIFY_REGISTER_EVENT_OUT } else { 0 };
        let trigger = SOCK_NOTIFY_TRIGGER_ONESHOT | SOCK_NOTIFY_TRIGGER_LEVEL;
        self.call(port, socket, key, read | write, SOCK_NOTIFY_OP_ENABLE, trigger)
    }

    /// Removes the registration of `socket`, which posts its last packet.
    ///
    /// # Errors
    ///
    /// The system's error; then no packet follows.
    pub(crate) fn remove(
        self,
        port: BorrowedHandle<'_>,
        socket: BorrowedHandle<'_>,
        key: usize,
    ) -> Result<(), Error> {
        self.call(port, socket, key, 0, SOCK_NOTIFY_OP_REMOVE, 0)
    }

    fn call(
        self,
        port: BorrowedHandle<'_>,
        socket: BorrowedHandle<'_>,
        key: usize,
        filter: u32,
        operation: u32,
        trigger: u32,
    ) -> Result<(), Error> {
        // The binding types the constants wider than the fields they go in.
        let [filter_low, filter_high, ..] = filter.to_le_bytes();
        let ([operation, ..], [trigger, ..]) = (operation.to_le_bytes(), trigger.to_le_bytes());
        let mut registration = SOCK_NOTIFY_REGISTRATION {
            socket: socket.as_raw_handle().addr(),
            completionKey: ptr::without_provenance_mut(key),
            eventFilter: u16::from_le_bytes([filter_low, filter_high]),
            operation,
            triggerFlags: trigger,
            registrationResult: 0,
        };
        // SAFETY: both handles are open, `registration` is one writable
        // entry, and no completions are asked for. The key is never
        // dereferenced.
        let code = unsafe {
            (self.0)(
                port.as_raw_handle(),
                1,
                &raw mut registration,
                0,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        match (code, registration.registrationResult) {
            (ERROR_SUCCESS, ERROR_SUCCESS) => Ok(()),
            (ERROR_SUCCESS, code) | (code, _) => Err(Error::from_win32(code)),
        }
    }
}

/// Decodes the byte count of a packet for a wait of `interest`.
pub(crate) fn notice(events: u32, interest: PollInterest) -> Notice {
    if events & SOCK_NOTIFY_EVENT_REMOVE != 0 {
        return Notice::Removed;
    }
    let hangup = if interest.contains(PollInterest::IN) {
        PollEvents::HUP | PollEvents::IN
    } else {
        PollEvents::HUP
    };
    let seen = [
        (SOCK_NOTIFY_EVENT_IN, PollEvents::IN),
        (SOCK_NOTIFY_EVENT_OUT, PollEvents::OUT),
        (SOCK_NOTIFY_EVENT_ERR, PollEvents::ERR),
        (SOCK_NOTIFY_EVENT_HANGUP, hangup),
    ];
    let seen = seen.into_iter().filter(|&(flag, _)| events & flag != 0);
    Notice::Ready(seen.fold(PollEvents::empty(), |all, (_, event)| all | event))
}
