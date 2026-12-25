//! The functions for serial lines, I²C adapters, changes of files, and fences.

use core::num::NonZeroU32;

use charon::error::ErrorKind;
use charon::op::{
    DataBits, FlowControl, I2cAddress, I2cControl, Parity, SerialAccess, SerialConfig,
    SerialControl, SerialEvents, SerialQueue, Smbus, SmbusBit, StopBits, VnodeEvents,
};

use super::{charon_engine, charon_error, invalid, submit};
use crate::host::{DeviceOperation, FileId, HostError, Operation};

/// No parity bit.
pub const CHARON_PARITY_NONE: u32 = 0;
/// Even parity.
pub const CHARON_PARITY_EVEN: u32 = 1;
/// Odd parity.
pub const CHARON_PARITY_ODD: u32 = 2;

/// No flow control.
pub const CHARON_FLOW_NONE: u32 = 0;
/// The RTS and CTS lines.
pub const CHARON_FLOW_HARDWARE: u32 = 1;
/// The characters XON and XOFF, in both directions.
pub const CHARON_FLOW_SOFTWARE: u32 = 2;

/// Bytes that came and were not read.
pub const CHARON_SERIAL_RECEIVED: u32 = 1;
/// Bytes that were written and not sent.
pub const CHARON_SERIAL_UNSENT: u32 = 1 << 1;

/// A byte arrived. Windows only.
pub const CHARON_LINE_INPUT: u32 = 1;
/// The last byte to send left the buffer. Windows only.
pub const CHARON_LINE_OUTPUT_EMPTY: u32 = 1 << 2;
/// Clear to send changed.
pub const CHARON_LINE_CTS: u32 = 1 << 3;
/// Data set ready changed.
pub const CHARON_LINE_DSR: u32 = 1 << 4;
/// Carrier detect changed.
pub const CHARON_LINE_CARRIER: u32 = 1 << 5;
/// The peer sent a break. Windows only.
pub const CHARON_LINE_BREAK: u32 = 1 << 6;
/// A byte arrived broken or was lost. Windows only.
pub const CHARON_LINE_ERROR: u32 = 1 << 7;
/// The line rang, or stopped to.
pub const CHARON_LINE_RING: u32 = 1 << 8;

/// A name of the file was removed. It may have others.
pub const CHARON_CHANGE_DELETE: u32 = 1;
/// The contents changed, or an entry of the directory was added or removed.
pub const CHARON_CHANGE_WRITE: u32 = 1 << 1;
/// A write made the file longer.
pub const CHARON_CHANGE_EXTEND: u32 = 1 << 2;
/// The attributes changed, or the size by truncation.
pub const CHARON_CHANGE_ATTRIBUTES: u32 = 1 << 3;
/// The file got another name.
pub const CHARON_CHANGE_LINK: u32 = 1 << 4;
/// The file was renamed.
pub const CHARON_CHANGE_RENAME: u32 = 1 << 5;
/// The file system was unmounted, or access was revoked. This always ends the wait.
pub const CHARON_CHANGE_REVOKE: u32 = 1 << 6;

/// Only the address, with the read bit.
pub const CHARON_SMBUS_QUICK_READ: u32 = 0;
/// Only the address, with the write bit.
pub const CHARON_SMBUS_QUICK_WRITE: u32 = 1;
/// Read a byte without a command.
pub const CHARON_SMBUS_RECEIVE_BYTE: u32 = 2;
/// Write the byte `value` without a command.
pub const CHARON_SMBUS_SEND_BYTE: u32 = 3;
/// Read the byte at `command`.
pub const CHARON_SMBUS_READ_BYTE: u32 = 4;
/// Write the byte `value` at `command`.
pub const CHARON_SMBUS_WRITE_BYTE: u32 = 5;
/// Read the word at `command`, whose low byte comes first.
pub const CHARON_SMBUS_READ_WORD: u32 = 6;
/// Write the word `value` at `command`, its low byte first.
pub const CHARON_SMBUS_WRITE_WORD: u32 = 7;

// Those of the Rust API, which C needs as plain numbers.
const _: () = assert!(
    SerialEvents::all().bits()
        == CHARON_LINE_INPUT
            | CHARON_LINE_OUTPUT_EMPTY
            | CHARON_LINE_CTS
            | CHARON_LINE_DSR
            | CHARON_LINE_CARRIER
            | CHARON_LINE_BREAK
            | CHARON_LINE_ERROR
            | CHARON_LINE_RING
        && SerialEvents::CTS.bits() == CHARON_LINE_CTS
        && SerialEvents::RING.bits() == CHARON_LINE_RING
        && VnodeEvents::all().bits() == (CHARON_CHANGE_REVOKE << 1) - 1
        && VnodeEvents::WRITE.bits() == CHARON_CHANGE_WRITE
        && VnodeEvents::RENAME.bits() == CHARON_CHANGE_RENAME
);

/// How a serial line sends and receives.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct charon_serial {
    /// Bits per second, in both directions.
    pub baud: u32,
    /// Bits of a character, 5 to 8.
    pub data_bits: u32,
    /// CHARON_PARITY_*.
    pub parity: u32,
    /// 1 or 2.
    pub stop_bits: u32,
    /// CHARON_FLOW_*.
    pub flow: u32,
}

impl TryFrom<charon_serial> for SerialConfig {
    type Error = HostError;

    fn try_from(raw: charon_serial) -> Result<Self, HostError> {
        Ok(Self {
            baud: NonZeroU32::new(raw.baud).ok_or(ErrorKind::InvalidInput)?,
            data_bits: match raw.data_bits {
                5 => DataBits::Five,
                6 => DataBits::Six,
                7 => DataBits::Seven,
                8 => DataBits::Eight,
                _ => return Err(invalid()),
            },
            parity: match raw.parity {
                CHARON_PARITY_NONE => Parity::None,
                CHARON_PARITY_EVEN => Parity::Even,
                CHARON_PARITY_ODD => Parity::Odd,
                _ => return Err(invalid()),
            },
            stop_bits: match raw.stop_bits {
                1 => StopBits::One,
                2 => StopBits::Two,
                _ => return Err(invalid()),
            },
            flow: match raw.flow {
                CHARON_FLOW_NONE => FlowControl::None,
                CHARON_FLOW_HARDWARE => FlowControl::Hardware,
                CHARON_FLOW_SOFTWARE => FlowControl::Software,
                _ => return Err(invalid()),
            },
        })
    }
}

/// Whether only one may open a serial line.
pub(crate) fn serial_access(exclusive: u32) -> Result<SerialAccess, HostError> {
    match exclusive {
        0 => Ok(SerialAccess::Shared),
        1 => Ok(SerialAccess::Exclusive),
        _ => Err(invalid()),
    }
}

/// `CHARON_LINE_*`.
pub(crate) fn line_events(events: u32) -> Result<SerialEvents, HostError> {
    SerialEvents::from_bits(events).ok_or_else(invalid)
}

/// `CHARON_CHANGE_*`.
pub(crate) fn changes(changes: u32) -> Result<VnodeEvents, HostError> {
    VnodeEvents::from_bits(changes).ok_or_else(invalid)
}

/// The address of a device.
pub(crate) fn i2c_address(address: u8) -> Result<I2cAddress, HostError> {
    I2cAddress::new(address).ok_or_else(invalid)
}

/// `CHARON_SERIAL_*`.
pub(crate) fn serial_queue(queues: u32) -> Result<SerialQueue, HostError> {
    const BOTH: u32 = CHARON_SERIAL_RECEIVED | CHARON_SERIAL_UNSENT;
    match queues {
        CHARON_SERIAL_RECEIVED => Ok(SerialQueue::Input),
        CHARON_SERIAL_UNSENT => Ok(SerialQueue::Output),
        BOTH => Ok(SerialQueue::Both),
        _ => Err(invalid()),
    }
}

/// `CHARON_SMBUS_*`. What the transfer does not use is 0.
pub(crate) fn smbus(transfer: u32, command: u8, value: u16) -> Result<Smbus, HostError> {
    let byte = || u8::try_from(value).map_err(|_| invalid());
    let (done, uses_command, uses_value) = match transfer {
        CHARON_SMBUS_QUICK_READ => (Smbus::Quick(SmbusBit::Read), false, false),
        CHARON_SMBUS_QUICK_WRITE => (Smbus::Quick(SmbusBit::Write), false, false),
        CHARON_SMBUS_RECEIVE_BYTE => (Smbus::ReceiveByte, false, false),
        CHARON_SMBUS_SEND_BYTE => (Smbus::SendByte(byte()?), false, true),
        CHARON_SMBUS_READ_BYTE => (Smbus::ReadByte { command }, true, false),
        CHARON_SMBUS_WRITE_BYTE => (Smbus::WriteByte { command, value: byte()? }, true, true),
        CHARON_SMBUS_READ_WORD => (Smbus::ReadWord { command }, true, false),
        CHARON_SMBUS_WRITE_WORD => (Smbus::WriteWord { command, value }, true, true),
        _ => return Err(invalid()),
    };
    if (command != 0 && !uses_command) || (value != 0 && !uses_value) {
        return Err(invalid());
    }
    Ok(done)
}

/// Start to put a serial line in raw mode with these settings. If the system does not take all of them,
/// it gets the old ones back and the error is CHARON_ERROR_UNSUPPORTED.
///
/// # Safety
///
/// `settings` is null or readable. The rest is as for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_serial_configure(
    engine: *const charon_engine,
    file: u64,
    settings: *const charon_serial,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        // SAFETY: null or readable, as the caller promises.
        let settings = unsafe { settings.as_ref() }.ok_or(ErrorKind::InvalidInput)?;
        let control = SerialControl::Configure(SerialConfig::try_from(*settings)?);
        Ok(Operation::Device(DeviceOperation::Serial(FileId(file), control)))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to discard bytes of a serial line. `queues` has CHARON_SERIAL_RECEIVED, CHARON_SERIAL_UNSENT
/// or both.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_serial_discard(
    engine: *const charon_engine,
    file: u64,
    queues: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        Ok(Operation::Device(DeviceOperation::Serial(
            FileId(file),
            SerialControl::Discard(serial_queue(queues)?),
        )))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to refuse further opens of a serial line, or with 0 to allow them again. A superuser can
/// always open it. Windows never allows two.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_serial_exclusive(
    engine: *const charon_engine,
    file: u64,
    exclusive: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        let access = serial_access(exclusive)?;
        Ok(Operation::Device(DeviceOperation::Serial(FileId(file), SerialControl::Access(access))))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to wait until a serial line has sent everything that was written. This needs
/// CHARON_QUIRK_POOL_MAY_WAIT, because a cancellation does not end a wait that has started.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_serial_drain(
    engine: *const charon_engine,
    file: u64,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || Ok(Operation::Device(DeviceOperation::Drain(FileId(file))));
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to wait for one of the events CHARON_LINE_*. The value of the completion has those that
/// happened. Linux has only the changes of its four lines and needs CHARON_QUIRK_POOL_MAY_WAIT,
/// because a cancellation does not end a wait that has started. Only Linux and Windows have this.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_serial_wait(
    engine: *const charon_engine,
    file: u64,
    events: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        let events = line_events(events)?;
        Ok(Operation::Device(DeviceOperation::WaitSerial(FileId(file), events)))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to wait for one of the changes CHARON_CHANGE_* of a file or directory. The value of the
/// completion has those that happened since the start. Linux needs io_uring, and illumos and
/// Solaris need CHARON_QUIRK_WATCH_MISSES_TRUNCATION. Windows takes only a directory, and only
/// changes of its entries and attributes.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_watch(
    engine: *const charon_engine,
    file: u64,
    changes: u32,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        let changes = self::changes(changes)?;
        Ok(Operation::Device(DeviceOperation::Watch(FileId(file), changes)))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to wait for the work behind a `sync_file`, such as that of a GPU. If the work failed, the
/// error is CHARON_ERROR_FENCE_FAILED. Linux only.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_fence_wait(
    engine: *const charon_engine,
    file: u64,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || Ok(Operation::Device(DeviceOperation::Fence(FileId(file))));
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to ask an I2C adapter, `/dev/i2c-*`, for its functions. The value of the completion has the
/// bits I2C_FUNC_* of Linux, the only system that has this.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_i2c_functions(
    engine: *const charon_engine,
    file: u64,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || Ok(Operation::Device(DeviceOperation::I2c(FileId(file), I2cControl::Functions)));
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start to select the device that later transfers of this file go to, by its address, 0 to 127. No
/// transfer may run meanwhile.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_i2c_select(
    engine: *const charon_engine,
    file: u64,
    address: u8,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        let address = i2c_address(address)?;
        Ok(Operation::Device(DeviceOperation::I2c(FileId(file), I2cControl::Select(address))))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}

/// Start an SMBus transfer with the selected device. `transfer` is one of CHARON_SMBUS_*, which tells
/// what `command` and `value` are; one that it does not name is 0. The value of the completion is the
/// byte or word that was read.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_i2c_transfer(
    engine: *const charon_engine,
    file: u64,
    transfer: u32,
    command: u8,
    value: u16,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let start = || {
        Ok(Operation::Device(DeviceOperation::I2c(
            FileId(file),
            I2cControl::Smbus(smbus(transfer, command, value)?),
        )))
    };
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, start) }
}
