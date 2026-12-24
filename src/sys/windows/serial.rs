//! Communication ports, controlled during `submit`.

use std::os::windows::io::{AsRawHandle as _, BorrowedHandle};

use windows_sys::Win32::Devices::Communication::{
    COMMTIMEOUTS, DCB, EVENPARITY, GetCommMask, GetCommState, GetCommTimeouts, NOPARITY, ODDPARITY,
    ONESTOPBIT, PURGE_RXCLEAR, PURGE_TXCLEAR, PurgeComm, SetCommMask, SetCommState,
    SetCommTimeouts, TWOSTOPBITS, WaitCommEvent,
};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Storage::FileSystem::FlushFileBuffers;
use windows_sys::Win32::System::IO::OVERLAPPED;
use windows_sys::core::BOOL;

use super::check;
use crate::error::{Error, ErrorKind};
use crate::op::{
    DataBits, FlowControl, Parity, SerialAccess, SerialConfig, SerialControl, SerialEvents,
    SerialQueue, StopBits,
};
use crate::sys::Moved;

/// The bits of `DCB` (`winbase.h`) from `fBinary` to `fAbortOnError`.
mod bits {
    pub(super) const BINARY: u32 = 1 << 0;
    pub(super) const PARITY: u32 = 1 << 1;
    pub(super) const CTS_FLOW: u32 = 1 << 2;
    /// `DTR_CONTROL_ENABLE` in the field `fDtrControl`.
    pub(super) const DTR_ENABLE: u32 = 1 << 4;
    pub(super) const SEND_XON_XOFF: u32 = 1 << 8;
    pub(super) const RECEIVE_XON_XOFF: u32 = 1 << 9;
    /// `RTS_CONTROL_ENABLE` in the field `fRtsControl`.
    pub(super) const RTS_ENABLE: u32 = 1 << 12;
    /// `RTS_CONTROL_HANDSHAKE` in the field `fRtsControl`.
    pub(super) const RTS_HANDSHAKE: u32 = 2 << 12;
    /// Every named bit: those above, the other flow control, the character
    /// replacement and the stop on an error.
    pub(super) const ALL: u32 = (1 << 15) - 1;
}

/// A read ends with the first bytes to arrive, as on a Unix terminal in raw
/// mode, and waits 49 days for them, the longest `COMMTIMEOUTS` can say
/// this way. A write has no timeout.
const TIMEOUTS: COMMTIMEOUTS = COMMTIMEOUTS {
    ReadIntervalTimeout: u32::MAX,
    ReadTotalTimeoutMultiplier: u32::MAX,
    ReadTotalTimeoutConstant: u32::MAX - 1,
    WriteTotalTimeoutMultiplier: 0,
    WriteTotalTimeoutConstant: 0,
};

fn state(handle: BorrowedHandle<'_>) -> Result<DCB, Error> {
    let mut dcb =
        DCB { DCBlength: const { crate::num::const_u32(size_of::<DCB>()) }, ..DCB::default() };
    // SAFETY: the handle is open for the call, and `dcb` is writable.
    check(unsafe { GetCommState(handle.as_raw_handle(), &raw mut dcb) })
        .map_err(Error::from_win32)?;
    Ok(dcb)
}

fn set_state(handle: BorrowedHandle<'_>, dcb: &DCB) -> Result<(), Error> {
    // SAFETY: the handle is open for the call, which only reads `dcb`.
    check(unsafe { SetCommState(handle.as_raw_handle(), dcb) }).map_err(Error::from_win32)
}

fn timeouts(handle: BorrowedHandle<'_>) -> Result<COMMTIMEOUTS, Error> {
    let mut timeouts = COMMTIMEOUTS::default();
    // SAFETY: the handle is open for the call, and `timeouts` is writable.
    check(unsafe { GetCommTimeouts(handle.as_raw_handle(), &raw mut timeouts) })
        .map_err(Error::from_win32)?;
    Ok(timeouts)
}

fn set_timeouts(handle: BorrowedHandle<'_>, timeouts: &COMMTIMEOUTS) -> Result<(), Error> {
    // SAFETY: the handle is open for the call, which only reads `timeouts`.
    check(unsafe { SetCommTimeouts(handle.as_raw_handle(), timeouts) }).map_err(Error::from_win32)
}

/// The line settings a [`SerialConfig`] names, as `DCB` holds them. The
/// inbox driver never reports `fParity` back; `Parity` says which it is.
const fn line(dcb: &DCB) -> (u32, u32, u8, u8, u8) {
    (
        dcb.BaudRate,
        dcb._bitfield & bits::ALL & !bits::PARITY,
        dcb.ByteSize,
        dcb.Parity,
        dcb.StopBits,
    )
}

/// Runs `control` on a communication port at once. None of the calls waits
/// for the line; a serial adapter's driver may wait for its device, as on
/// Unix. A port opens for one handle at a time, so it is always exclusive.
pub(crate) fn serial_control(
    handle: BorrowedHandle<'_>,
    control: SerialControl,
) -> (Result<u32, Error>, Moved) {
    let result = match control {
        SerialControl::Configure(config) => return configure(handle, config),
        SerialControl::Discard(queue) => {
            let queues = match queue {
                SerialQueue::Input => PURGE_RXCLEAR,
                SerialQueue::Output => PURGE_TXCLEAR,
                SerialQueue::Both => PURGE_RXCLEAR | PURGE_TXCLEAR,
            };
            // SAFETY: the handle is open for the call.
            check(unsafe { PurgeComm(handle.as_raw_handle(), queues) }).map_err(Error::from_win32)
        }
        // Reading the state tells a port from another device.
        SerialControl::Access(SerialAccess::Exclusive) => state(handle).map(drop),
        SerialControl::Access(SerialAccess::Shared) => Err(Error::new(ErrorKind::Unsupported)),
    };
    (result.map(|()| 0), Moved::Nothing)
}

/// Waits until the driver of a communication port has sent what was written to it.
pub(crate) fn drain_serial(handle: BorrowedHandle<'_>) -> Result<u32, Error> {
    // Tells a port from a file, whose cache the flush would write out.
    state(handle)?;
    // SAFETY: the handle is open for the call.
    check(unsafe { FlushFileBuffers(handle.as_raw_handle()) }).map_err(Error::from_win32)?;
    Ok(0)
}

/// Starts a wait for `events` on a communication port, which `entry` completes. The port
/// stores what happened in `seen`. Returns 0 with the error in place on failure.
///
/// # Safety
/// `entry` and `seen` must stay valid, and unused by others, until the wait completes.
pub(crate) unsafe fn wait_event(
    handle: HANDLE,
    events: SerialEvents,
    seen: *mut u32,
    entry: *mut OVERLAPPED,
) -> BOOL {
    let mut now = 0;
    // SAFETY: the handle is open for the call, and `now` is writable.
    if unsafe { GetCommMask(handle, &raw mut now) } == 0 {
        return 0;
    }
    // Setting it also forgets what happened since the last wait.
    // SAFETY: the handle is open for the call.
    if now != events.bits() && unsafe { SetCommMask(handle, events.bits()) } == 0 {
        return 0;
    }
    // SAFETY: the caller vouches for both.
    unsafe { WaitCommEvent(handle, seen, entry) }
}

/// `SetCommState` in raw mode and [`TIMEOUTS`], then a read-back of every
/// requested setting. `SetCommState` is several device requests, so any
/// failure puts the previous settings back.
fn configure(handle: BorrowedHandle<'_>, config: SerialConfig) -> (Result<u32, Error>, Moved) {
    let saved = state(handle).and_then(|dcb| Ok((dcb, timeouts(handle)?)));
    let (saved, saved_timeouts) = match saved {
        Ok(saved) => saved,
        Err(error) => return (Err(error), Moved::Nothing),
    };
    let (parity_bit, parity) = match config.parity {
        Parity::None => (0, NOPARITY),
        Parity::Even => (bits::PARITY, EVENPARITY),
        Parity::Odd => (bits::PARITY, ODDPARITY),
    };
    let flow = match config.flow {
        FlowControl::None => bits::RTS_ENABLE,
        FlowControl::Hardware => bits::RTS_HANDSHAKE | bits::CTS_FLOW,
        FlowControl::Software => bits::RTS_ENABLE | bits::SEND_XON_XOFF | bits::RECEIVE_XON_XOFF,
    };
    let wanted = DCB {
        BaudRate: config.baud.get(),
        _bitfield: (saved._bitfield & !bits::ALL)
            | bits::BINARY
            | bits::DTR_ENABLE
            | parity_bit
            | flow,
        ByteSize: match config.data_bits {
            DataBits::Five => 5,
            DataBits::Six => 6,
            DataBits::Seven => 7,
            DataBits::Eight => 8,
        },
        Parity: parity,
        StopBits: match config.stop_bits {
            StopBits::One => ONESTOPBIT,
            StopBits::Two => TWOSTOPBITS,
        },
        // DC1 and DC3, as Unix terminals use.
        XonChar: 0x11,
        XoffChar: 0x13,
        ..saved
    };
    let applied = set_state(handle, &wanted)
        .and_then(|()| set_timeouts(handle, &TIMEOUTS))
        .and_then(|()| state(handle))
        .and_then(|now| {
            (line(&now) == line(&wanted)).then_some(0).ok_or(Error::new(ErrorKind::Unsupported))
        });
    if applied.is_ok() {
        return (applied, Moved::Nothing);
    }
    let restored = set_state(handle, &saved).is_ok()
        && set_timeouts(handle, &saved_timeouts).is_ok()
        && state(handle).is_ok_and(|now| line(&now) == line(&saved));
    (applied, if restored { Moved::Nothing } else { Moved::Unknown })
}
