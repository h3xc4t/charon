//! Typed SPI transactions on Linux `spidev` devices.
//!
//! A transaction is one blocking call that keeps no buffer afterwards, so it runs outside
//! the engine: make it on a thread that may block.
#![allow(unsafe_code, reason = "spidev ioctls take buffer addresses inside records")]

use alloc::vec::Vec;
use core::ffi::c_void;
use core::num::NonZeroU32;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::FileType;
use rustix::ioctl::{Direction, Ioctl, IoctlOutput, Opcode, Updater, opcode};

use crate::error::{Error, ErrorKind};

/// `SPIDEV_MAJOR`.
const MAJOR: u32 = 153;
const GROUP: u8 = b'k';
/// `SPI_IOC_RD_MODE32` and `SPI_IOC_WR_MODE32`.
const READ_MODE: Opcode = opcode::read::<u32>(GROUP, 5);
const WRITE_MODE: Opcode = opcode::write::<u32>(GROUP, 5);
/// `SPI_LSB_FIRST` and `SPI_LOOP`.
const LSB_FIRST: u32 = 0x08;
const LOOPBACK: u32 = 0x20;
/// The mode bits that [`SpiConfig`] decides. Others, such as an active-high chip select,
/// describe the board and stay.
const DECIDED: u32 = 0x03 | LSB_FIRST | LOOPBACK;
/// The size of an ioctl argument has 14 bits, or 13 on some architectures.
const MAX_SEGMENTS: usize = 255;

const fn invalid() -> Error {
    Error::new(ErrorKind::InvalidInput)
}

/// Clock polarity and phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SpiMode {
    /// The clock idles low. Bits are read on its first edge.
    Mode0 = 0,
    /// The clock idles low. Bits are read on its second edge.
    Mode1 = 1,
    /// The clock idles high. Bits are read on its first edge.
    Mode2 = 2,
    /// The clock idles high. Bits are read on its second edge.
    Mode3 = 3,
}

impl SpiMode {
    const fn bits(self) -> u32 {
        match self {
            Self::Mode0 => 0,
            Self::Mode1 => 1,
            Self::Mode2 => 2,
            Self::Mode3 => 3,
        }
    }
}

/// Which bit of a byte goes first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpiBitOrder {
    /// The most significant one, as most devices expect.
    MsbFirst,
    /// The least significant one. Many controllers refuse it.
    LsbFirst,
}

/// Where received bits come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpiInput {
    /// The peripheral.
    Device,
    /// This controller's own output, for tests. The clock, data and chip select outputs may
    /// still move, so a connected peripheral may still act. Many controllers refuse it.
    Loopback,
}

/// How to talk to a device. Words have eight bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpiConfig {
    /// Clock polarity and phase.
    pub mode: SpiMode,
    /// Bit order.
    pub bit_order: SpiBitOrder,
    /// Input.
    pub input: SpiInput,
    /// Fastest clock in hertz. The controller picks the nearest one it has below this, and
    /// never exceeds the board's limit.
    pub max_speed: NonZeroU32,
}

/// What a segment does while the clock runs.
#[derive(Debug)]
pub enum SpiData<'a> {
    /// Send. What arrives is dropped.
    Write(&'a [u8]),
    /// Receive. Zeros are sent.
    Read(&'a mut [u8]),
    /// Send and receive at once. Both must have the same length.
    Exchange {
        /// Bytes to send.
        send: &'a [u8],
        /// Where the bytes that arrive go.
        receive: &'a mut [u8],
    },
}

/// The chip select between a segment and the next one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SpiSelect {
    /// Keep the device selected.
    #[default]
    Keep,
    /// Deselect it briefly.
    Pulse,
}

/// One part of a transaction.
#[derive(Debug)]
pub struct SpiSegment<'a> {
    /// The data.
    pub data: SpiData<'a>,
    /// Microseconds to wait after the last bit.
    pub delay_micros: u16,
    /// The chip select after this segment. The last segment always ends the transaction
    /// and must say [`SpiSelect::Keep`].
    pub then: SpiSelect,
}

impl<'a> From<SpiData<'a>> for SpiSegment<'a> {
    fn from(data: SpiData<'a>) -> Self {
        Self { data, delay_micros: 0, then: SpiSelect::Keep }
    }
}

/// `struct spi_ioc_transfer`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Transfer {
    send: u64,
    receive: u64,
    len: u32,
    speed: u32,
    delay_micros: u16,
    word_bits: u8,
    pulse: u8,
    lanes: [u8; 2],
    word_delay: u8,
    pad: u8,
}
const _: () = {
    assert!(size_of::<Transfer>() == 32);
    assert!(core::mem::offset_of!(Transfer, delay_micros) == 24);
    assert!(core::mem::offset_of!(Transfer, pulse) == 27);
};

/// `SPI_IOC_MESSAGE(n)`.
struct Message<'a>(&'a mut [Transfer]);

// SAFETY: the opcode carries the size of the records, which the pointer refers to. The
// kernel only reads them. It writes to the buffers they name, which `transact` borrows.
unsafe impl Ioctl for Message<'_> {
    type Output = usize;
    const IS_MUTATING: bool = true;

    fn opcode(&self) -> Opcode {
        opcode::from_components(Direction::Write, GROUP, 0, size_of_val(self.0))
    }

    fn as_ptr(&mut self) -> *mut c_void {
        self.0.as_mut_ptr().cast()
    }

    unsafe fn output_from_ptr(
        out: IoctlOutput,
        _: *mut c_void,
    ) -> rustix::io::Result<Self::Output> {
        usize::try_from(out).map_err(|_| rustix::io::Errno::INVAL)
    }
}

/// Check every segment and describe it to the kernel. Returns the total length too.
fn describe(
    segments: &mut [SpiSegment<'_>],
    speed: NonZeroU32,
) -> Result<(Vec<Transfer>, usize), Error> {
    if segments.is_empty() || segments.len() > MAX_SEGMENTS {
        return Err(invalid());
    }
    let last = segments.len().strict_sub(1);
    let mut total = 0_usize;
    let mut transfers = crate::fallible::vec(segments.len())?;
    for (index, segment) in segments.iter_mut().enumerate() {
        let address = |pointer: usize| u64::try_from(pointer).map_err(|_| invalid());
        let (send, receive, len) = match &mut segment.data {
            SpiData::Write(send) => (address(send.as_ptr().expose_provenance())?, 0, send.len()),
            SpiData::Read(receive) => {
                (0, address(receive.as_mut_ptr().expose_provenance())?, receive.len())
            }
            SpiData::Exchange { send, receive } if send.len() == receive.len() => (
                address(send.as_ptr().expose_provenance())?,
                address(receive.as_mut_ptr().expose_provenance())?,
                send.len(),
            ),
            SpiData::Exchange { .. } => return Err(invalid()),
        };
        // An empty segment has an address that is not worth passing on.
        if len == 0 || (index == last && segment.then == SpiSelect::Pulse) {
            return Err(invalid());
        }
        total = total.checked_add(len).ok_or_else(invalid)?;
        transfers.push(Transfer {
            send,
            receive,
            len: u32::try_from(len).map_err(|_| invalid())?,
            speed: speed.get(),
            delay_micros: segment.delay_micros,
            word_bits: 8,
            pulse: match segment.then {
                SpiSelect::Keep => 0,
                SpiSelect::Pulse => 1,
            },
            ..Transfer::default()
        });
    }
    // The kernel returns the total as an `int`.
    i32::try_from(total).map_err(|_| invalid())?;
    Ok((transfers, total))
}

const fn mode_bits(config: SpiConfig, current: u32) -> u32 {
    let order = match config.bit_order {
        SpiBitOrder::MsbFirst => 0,
        SpiBitOrder::LsbFirst => LSB_FIRST,
    };
    let input = match config.input {
        SpiInput::Device => 0,
        SpiInput::Loopback => LOOPBACK,
    };
    (current & !DECIDED) | config.mode.bits() | order | input
}

fn read_mode(device: BorrowedFd<'_>) -> Result<u32, Error> {
    let mut mode = 0;
    // SAFETY: this request writes one `u32`.
    let request = unsafe { Updater::<READ_MODE, u32>::new(&mut mode) };
    // SAFETY: the descriptor is a spidev device, which defines this request.
    unsafe { rustix::ioctl::ioctl(device, request) }?;
    Ok(mode)
}

/// A device behind an SPI controller, such as `/dev/spidev0.0`.
///
/// The kernel keeps one mode per device, not per descriptor. If something else also opens
/// the device and changes its mode, transactions here run in that mode.
#[derive(Debug)]
pub struct SpiDevice {
    device: OwnedFd,
    max_speed: NonZeroU32,
}

impl AsFd for SpiDevice {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.device.as_fd()
    }
}

impl SpiDevice {
    /// Take an open `spidev` device and set its mode. Moves no data. A controller may move
    /// the clock line to its new idle level.
    ///
    /// # Errors
    /// Returns the descriptor with `InvalidInput` if it is no `spidev` device or the
    /// controller refuses the mode, or with the OS error.
    pub fn new(device: OwnedFd, config: SpiConfig) -> Result<Self, (Error, OwnedFd)> {
        match Self::configure(device.as_fd(), config) {
            Ok(()) => Ok(Self { device, max_speed: config.max_speed }),
            Err(error) => Err((error, device)),
        }
    }

    fn configure(device: BorrowedFd<'_>, config: SpiConfig) -> Result<(), Error> {
        let stat = rustix::fs::fstat(device)?;
        // Other drivers give these request numbers other meanings.
        if FileType::from_raw_mode(stat.st_mode) != FileType::CharacterDevice
            || rustix::fs::major(stat.st_rdev) != MAJOR
        {
            return Err(invalid());
        }
        let mut mode = mode_bits(config, read_mode(device)?);
        // SAFETY: this request reads one `u32`.
        let request = unsafe { Updater::<WRITE_MODE, u32>::new(&mut mode) };
        // SAFETY: the descriptor is a spidev device, which defines this request.
        unsafe { rustix::ioctl::ioctl(device, request) }?;
        if read_mode(device)? & DECIDED == mode & DECIDED { Ok(()) } else { Err(invalid()) }
    }

    /// Run all segments in order as one transaction, with the device selected throughout
    /// unless a segment says otherwise. Blocks until it ends, and cannot be cancelled.
    ///
    /// # Errors
    /// Before anything moves: `InvalidInput` for no segments, more than 255, an empty one,
    /// unequal lengths in [`SpiData::Exchange`] or a pulse after the last, and `EMSGSIZE`
    /// for more than the `bufsiz` parameter of `spidev`, 4096 bytes unless changed, in one
    /// direction. After any other error the device may have received any part, and nothing
    /// is tried again. Received bytes count only after success.
    pub fn transact(&self, segments: &mut [SpiSegment<'_>]) -> Result<(), Error> {
        let (mut transfers, total) = describe(segments, self.max_speed)?;
        // SAFETY: each record names buffers that `segments` borrows until this returns, the
        // receiving ones exclusively. The kernel copies and keeps no address.
        let moved = unsafe { rustix::ioctl::ioctl(&self.device, Message(&mut transfers)) }?;
        if moved == total { Ok(()) } else { Err(Error::new(ErrorKind::InvalidData)) }
    }
}

#[cfg(test)]
#[path = "../tests/unit/linux/spi.rs"]
mod tests;

#[cfg(test)]
#[cfg(not(miri))]
#[path = "../tests/kernel/linux/spi.rs"]
mod kernel_tests;
