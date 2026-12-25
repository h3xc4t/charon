//! USB bulk transfers (Linux `usbfs`).
//!
//! [`UsbBulk`] opens a device node, claims one interface and keeps several transfers in
//! flight. It runs outside the engine: usbfs hands every finished transfer of an open
//! device out through one queue, so one value must own them all.
#![allow(unsafe_code, reason = "usbfs requests and the records the kernel fills in")]

use core::ffi::c_void;
use core::ptr::{NonNull, null_mut};
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::fs::{Mode, OFlags};

use crate::error::{Error, ErrorKind};
use crate::fallible;

/// `struct usbdevfs_urb` of `linux/usbdevice_fs.h` without its isochronous tail.
#[repr(C)]
struct Urb {
    kind: u8,
    endpoint: u8,
    status: libc::c_int,
    flags: libc::c_uint,
    buffer: *mut c_void,
    buffer_length: libc::c_int,
    actual_length: libc::c_int,
    start_frame: libc::c_int,
    packets: libc::c_int,
    error_count: libc::c_int,
    signal: libc::c_uint,
    context: *mut c_void,
}

/// `struct usbdevfs_ctrltransfer`.
#[repr(C)]
struct Control {
    request_type: u8,
    request: u8,
    value: u16,
    index: u16,
    length: u16,
    timeout: u32,
    data: *mut c_void,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    use core::mem::offset_of;
    assert!(size_of::<Urb>() == 56);
    assert!(offset_of!(Urb, buffer) == 16);
    assert!(offset_of!(Urb, actual_length) == 28);
    assert!(offset_of!(Urb, context) == 48);
    assert!(size_of::<Control>() == 24);
    assert!(offset_of!(Control, data) == 16);
};

/// `USBDEVFS_URB_TYPE_BULK`.
const BULK: u8 = 3;
const CONTROL: libc::Ioctl = libc::_IOWR::<Control>(0x55, 0); // 'U'
const SUBMIT: libc::Ioctl = libc::_IOR::<Urb>(0x55, 10);
const DISCARD: libc::Ioctl = libc::_IO(0x55, 11);
const REAP_NOW: libc::Ioctl = libc::_IOW::<*mut c_void>(0x55, 13);
const CLAIM: libc::Ioctl = libc::_IOR::<libc::c_uint>(0x55, 15);
const CLEAR_HALT: libc::Ioctl = libc::_IOR::<libc::c_uint>(0x55, 21);

/// How to open a [`UsbBulk`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbSetup {
    /// `bInterfaceNumber` of the interface to claim.
    pub interface: u8,
    /// Most transfers in flight at once.
    pub transfers: u16,
    /// Bytes each transfer can hold. At least the packet size of every endpoint.
    pub buffer_size: u32,
}

/// The way data moves through an endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UsbDirection {
    /// From the device to this machine.
    In,
    /// From this machine to the device.
    Out,
}

/// A bulk endpoint of the claimed interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UsbEndpoint {
    address: u8,
    packet: u16,
}

impl UsbEndpoint {
    /// `bEndpointAddress`: the number, with the top bit set for [`UsbDirection::In`].
    #[must_use]
    pub const fn address(self) -> u8 {
        self.address
    }

    /// Which way data moves.
    #[must_use]
    pub const fn direction(self) -> UsbDirection {
        if self.address & 0x80 == 0 { UsbDirection::Out } else { UsbDirection::In }
    }

    /// Largest packet in bytes. A transfer from the device ends early at a shorter one.
    #[must_use]
    pub const fn packet_size(self) -> u16 {
        self.packet
    }
}

/// Names one submitted transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UsbTransferId {
    slot: u16,
    generation: u32,
}

/// A finished transfer.
#[derive(Debug)]
#[must_use]
pub struct UsbCompleted<'device> {
    /// The transfer.
    pub id: UsbTransferId,
    /// Its endpoint.
    pub endpoint: UsbEndpoint,
    /// How it ended: `Canceled` after [`UsbBulk::cancel`]. After a stall (`EPIPE`), call
    /// [`UsbBulk::clear_halt`].
    pub result: Result<(), Error>,
    /// Bytes moved, also when `result` is an error.
    pub transferred: u32,
    /// The bytes received; empty for [`UsbDirection::Out`].
    pub data: &'device [u8],
}

/// Room for one transfer. The kernel keeps both addresses while it is in flight.
#[derive(Debug)]
struct Slot {
    urb: NonNull<Urb>,
    buffer: NonNull<[u8]>,
    generation: u32,
    /// The endpoint of the transfer in flight.
    busy: Option<UsbEndpoint>,
}

impl Slot {
    fn new(size: usize) -> Result<Self, Error> {
        let urb = fallible::boxed(Urb::empty())?;
        let buffer = fallible::boxed_slice(size, |_| 0_u8)?;
        let (urb, buffer) = (Box::into_raw(urb), Box::into_raw(buffer));
        // SAFETY: a box is never null.
        let urb = unsafe { NonNull::new_unchecked(urb) };
        // SAFETY: as above.
        let buffer = unsafe { NonNull::new_unchecked(buffer) };
        Ok(Self { urb, buffer, generation: 0, busy: None })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        // The kernel writes to these only while `next_completed` reaps, which is over.
        // SAFETY: `new` took it from a box, and nothing borrows it any more.
        drop(unsafe { Box::from_raw(self.urb.as_ptr()) });
        // SAFETY: as above.
        drop(unsafe { Box::from_raw(self.buffer.as_ptr()) });
    }
}

/// One claimed interface of a USB device and its bulk transfers.
///
/// [`UsbBulk::send`] and [`UsbBulk::receive`] start a transfer and return at once.
/// [`UsbBulk::next_completed`] takes finished ones. The descriptor becomes writable, not
/// readable, when one is ready: wait for that with the engine's poll operation.
///
/// The kernel copies data to send when a transfer starts, and received data only within
/// [`UsbBulk::next_completed`]. Dropping the value cancels what is in flight and releases the
/// interface.
#[derive(Debug)]
pub struct UsbBulk {
    /// Closed first, which cancels the transfers in flight.
    device: OwnedFd,
    endpoints: Vec<UsbEndpoint>,
    slots: Vec<Slot>,
}

// SAFETY: the allocations of the slots belong to this value alone, and usbfs lets any thread
// of the process submit and reap.
unsafe impl Send for UsbBulk {}

impl AsFd for UsbBulk {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.device.as_fd()
    }
}

impl UsbBulk {
    /// Opens the device node at `path`, such as `/dev/bus/usb/001/004`, and claims an
    /// interface in its first alternate setting.
    ///
    /// It asks the device for its active configuration, which can take up to a second. The
    /// interface must have no kernel driver: this does not detach one.
    ///
    /// # Errors
    /// `InvalidInput` for a size of zero, a buffer smaller than an endpoint's packet, or an
    /// interface that is missing or has no bulk endpoint. Otherwise the normalized error, such
    /// as that of a claimed interface (`EBUSY`) or missing write permission.
    pub fn open(path: &Path, setup: UsbSetup) -> Result<Self, Error> {
        let invalid = Error::new(ErrorKind::InvalidInput);
        let size = usize::try_from(setup.buffer_size).map_err(|_| invalid)?;
        // The kernel takes the length as an `int`.
        if size == 0 || setup.transfers == 0 || i32::try_from(setup.buffer_size).is_err() {
            return Err(invalid);
        }
        let device = rustix::fs::open(path, OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())?;
        let descriptors = read_descriptors(device.as_fd())?;
        let endpoints =
            bulk_endpoints(&descriptors, active_configuration(device.as_fd())?, setup.interface)?;
        if endpoints.iter().any(|endpoint| u32::from(endpoint.packet) > setup.buffer_size) {
            return Err(invalid);
        }
        let mut slots = fallible::vec(usize::from(setup.transfers))?;
        for _ in 0..setup.transfers {
            slots.push(Slot::new(size)?);
        }
        let mut interface = libc::c_uint::from(setup.interface);
        // SAFETY: the request reads one `unsigned int`.
        unsafe { ioctl(device.as_fd(), CLAIM, (&raw mut interface).cast()) }?;
        Ok(Self { device, endpoints, slots })
    }

    /// The bulk endpoints of the interface.
    #[must_use]
    pub fn endpoints(&self) -> &[UsbEndpoint] {
        &self.endpoints
    }

    /// The first bulk endpoint in one direction.
    #[must_use]
    pub fn endpoint(&self, direction: UsbDirection) -> Option<UsbEndpoint> {
        self.endpoints.iter().copied().find(|endpoint| endpoint.direction() == direction)
    }

    /// Starts to send a copy of `data`. Empty data sends one empty packet.
    ///
    /// # Errors
    /// `InvalidInput` if `endpoint` is not an [`UsbDirection::Out`] endpoint of this interface
    /// or `data` exceeds the buffer size, `Busy` if every transfer is in flight, otherwise the
    /// normalized error. Nothing was started.
    pub fn send(&mut self, endpoint: UsbEndpoint, data: &[u8]) -> Result<UsbTransferId, Error> {
        let device = self.device.as_fd();
        let slot = free_slot(&mut self.slots, &self.endpoints, endpoint, UsbDirection::Out)?;
        if data.len() > slot.1.buffer.len() {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        let target = slot.1.buffer.cast::<u8>();
        // SAFETY: the slot is free, so nothing else uses its buffer, which has room for `data`.
        unsafe { target.copy_from_nonoverlapping(NonNull::from(data).cast(), data.len()) };
        submit(device, slot, endpoint, data.len())
    }

    /// Starts to receive. The transfer ends when its buffer is full or the device sends a
    /// packet shorter than [`UsbEndpoint::packet_size`].
    ///
    /// It asks for as many whole packets as the buffer holds, so the device cannot send more
    /// than was asked for.
    ///
    /// # Errors
    /// `InvalidInput` if `endpoint` is not an [`UsbDirection::In`] endpoint of this interface,
    /// `Busy` if every transfer is in flight, otherwise the normalized error. Nothing was
    /// started.
    pub fn receive(&mut self, endpoint: UsbEndpoint) -> Result<UsbTransferId, Error> {
        let device = self.device.as_fd();
        let slot = free_slot(&mut self.slots, &self.endpoints, endpoint, UsbDirection::In)?;
        let packet = usize::from(endpoint.packet);
        let packets = slot.1.buffer.len().checked_div(packet);
        let size = packets.and_then(|packets| packets.checked_mul(packet));
        submit(device, slot, endpoint, size.ok_or(Error::new(ErrorKind::InvalidInput))?)
    }

    /// Asks the kernel to stop a transfer. It still finishes through
    /// [`UsbBulk::next_completed`], with the bytes that moved until then, or as a success if
    /// it was done already.
    ///
    /// # Errors
    /// `NotFound` if the transfer was taken before, otherwise the normalized error.
    pub fn cancel(&mut self, id: UsbTransferId) -> Result<(), Error> {
        let slot = self
            .slots
            .get(usize::from(id.slot))
            .filter(|slot| slot.busy.is_some() && slot.generation == id.generation)
            .ok_or(Error::new(ErrorKind::NotFound))?;
        // SAFETY: the request only compares the address with those in flight.
        match unsafe { ioctl(self.device.as_fd(), DISCARD, slot.urb.as_ptr().cast()) } {
            // It has finished and waits to be taken.
            Err(error) if error.os_code() == libc::EINVAL => Ok(()),
            result => result,
        }
    }

    /// Lets a stalled endpoint go on (`USBDEVFS_CLEAR_HALT`). It waits for the device's answer.
    ///
    /// # Errors
    /// `InvalidInput` if `endpoint` is not one of this interface, otherwise the normalized
    /// error.
    pub fn clear_halt(&mut self, endpoint: UsbEndpoint) -> Result<(), Error> {
        if !self.endpoints.contains(&endpoint) {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        let mut address = libc::c_uint::from(endpoint.address);
        // SAFETY: the request reads one `unsigned int`.
        unsafe { ioctl(self.device.as_fd(), CLEAR_HALT, (&raw mut address).cast()) }
    }

    /// Takes one finished transfer without waiting, or `None` if there is none. Its slot is
    /// free again when the result is dropped.
    ///
    /// # Errors
    /// The normalized error of the device. After an unplug every waiting transfer finishes with
    /// an error first, then this returns `ENODEV`.
    pub fn next_completed(&mut self) -> Result<Option<UsbCompleted<'_>>, Error> {
        let mut done: *mut c_void = null_mut();
        // SAFETY: the request stores one pointer, after it updated the record it points to and
        // that record's buffer. Both belong to this value and are not borrowed here.
        match unsafe { ioctl(self.device.as_fd(), REAP_NOW, (&raw mut done).cast()) } {
            Err(error) if error.os_code() == libc::EAGAIN => return Ok(None),
            result => result?,
        }
        // Only this value's own records were submitted, but the address came from outside.
        let broken = Error::new(ErrorKind::Other);
        let (index, slot) = (0..=u16::MAX)
            .zip(&mut self.slots)
            .find(|(_, slot)| core::ptr::eq(slot.urb.as_ptr().cast(), done))
            .ok_or(broken)?;
        // SAFETY: the record is initialized, and the kernel has given it back.
        let urb = unsafe { slot.urb.read() };
        let endpoint = slot.busy.take().ok_or(broken)?;
        let id = UsbTransferId { slot: index, generation: slot.generation };
        let transferred = u32::try_from(urb.actual_length).map_err(|_| broken)?;
        // SAFETY: the buffer is initialized. The result borrows `self`, so no transfer can
        // reuse the buffer before the result is gone.
        let data = unsafe { slot.buffer.as_ref() };
        let data = match endpoint.direction() {
            UsbDirection::In => {
                data.get(..usize::try_from(transferred).map_err(|_| broken)?).ok_or(broken)?
            }
            UsbDirection::Out => &[],
        };
        let result = match urb.status {
            0 => Ok(()),
            // `ENOENT` in a record means that `cancel` stopped it.
            status if status == -libc::ENOENT => {
                Err(Error::with_os_code(ErrorKind::Canceled, libc::ENOENT))
            }
            // The kernel stores a negated `errno`.
            status => Err(std::io::Error::from_raw_os_error(status.wrapping_neg()).into()),
        };
        Ok(Some(UsbCompleted { id, endpoint, result, transferred, data }))
    }
}

/// A free slot and its index, for a transfer with one of `endpoints` in `direction`.
fn free_slot<'slots>(
    slots: &'slots mut [Slot],
    endpoints: &[UsbEndpoint],
    endpoint: UsbEndpoint,
    direction: UsbDirection,
) -> Result<(u16, &'slots mut Slot), Error> {
    if endpoint.direction() != direction || !endpoints.contains(&endpoint) {
        return Err(Error::new(ErrorKind::InvalidInput));
    }
    let free = (0..=u16::MAX).zip(slots).find(|(_, slot)| slot.busy.is_none());
    free.ok_or(Error::new(ErrorKind::Busy))
}

/// Start a transfer of the first `length` bytes of a free slot's buffer.
fn submit(
    device: BorrowedFd<'_>,
    (index, slot): (u16, &mut Slot),
    endpoint: UsbEndpoint,
    length: usize,
) -> Result<UsbTransferId, Error> {
    let urb = Urb {
        kind: BULK,
        endpoint: endpoint.address,
        buffer: slot.buffer.as_ptr().cast(),
        buffer_length: libc::c_int::try_from(length)
            .map_err(|_| Error::new(ErrorKind::InvalidInput))?,
        ..Urb::empty()
    };
    // SAFETY: the slot is free, so the kernel does not hold this record.
    unsafe { slot.urb.write(urb) };
    // SAFETY: record and buffer stay in place until the device is closed, and the callers keep
    // `length` within the buffer.
    unsafe { ioctl(device, SUBMIT, slot.urb.as_ptr().cast()) }?;
    slot.generation = slot.generation.wrapping_add(1);
    slot.busy = Some(endpoint);
    Ok(UsbTransferId { slot: index, generation: slot.generation })
}

impl Urb {
    const fn empty() -> Self {
        Self {
            kind: 0,
            endpoint: 0,
            status: 0,
            flags: 0,
            buffer: null_mut(),
            buffer_length: 0,
            actual_length: 0,
            start_frame: 0,
            packets: 0,
            error_count: 0,
            signal: 0,
            context: null_mut(),
        }
    }
}

/// Issue one usbfs request.
///
/// # Safety
/// `argument` must be what `request` expects.
unsafe fn ioctl(
    device: BorrowedFd<'_>,
    request: libc::Ioctl,
    argument: *mut c_void,
) -> Result<(), Error> {
    // SAFETY: the caller passes the argument of this request.
    if unsafe { libc::ioctl(device.as_raw_fd(), request, argument) } == -1 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// The device descriptor and those of all its configurations.
fn read_descriptors(device: BorrowedFd<'_>) -> Result<Box<[u8]>, Error> {
    /// More than any real device has; one configuration has less than 64 KiB.
    const LIMIT: usize = 1 << 17;
    let mut bytes = fallible::boxed_slice(LIMIT, |_| 0_u8)?;
    let mut filled = 0;
    while let Some(rest) = bytes.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        match rustix::io::read(device, rest)? {
            // The zeros that follow end the walk through the descriptors.
            0 => return Ok(bytes),
            // A read returns at most the length it was given.
            count => filled = filled.saturating_add(count),
        }
    }
    Err(Error::new(ErrorKind::Unsupported))
}

/// Ask the device for `bConfigurationValue` of its active configuration.
fn active_configuration(device: BorrowedFd<'_>) -> Result<u8, Error> {
    let mut value = 0_u8;
    // `GET_CONFIGURATION`, a standard request to the device.
    let mut request = Control {
        request_type: 0x80,
        request: 8,
        value: 0,
        index: 0,
        length: 1,
        timeout: 1000,
        data: (&raw mut value).cast(),
    };
    // SAFETY: the request stores at most `length` bytes in `value` and does not keep it.
    unsafe { ioctl(device, CONTROL, (&raw mut request).cast()) }?;
    Ok(value)
}

/// The bulk endpoints of one interface in its first alternate setting.
fn bulk_endpoints(
    descriptors: &[u8],
    configuration: u8,
    interface: u8,
) -> Result<Vec<UsbEndpoint>, Error> {
    const DEVICE_LENGTH: usize = 18;
    let invalid = Error::new(ErrorKind::InvalidInput);
    let mut rest = descriptors.get(DEVICE_LENGTH..).ok_or(invalid)?;
    // Configuration descriptor: length, type 2, total length, interfaces, value.
    let body = loop {
        let &[_, 2, low, high, _, value, ..] = rest else { return Err(invalid) };
        let total = usize::from(u16::from_le_bytes([low, high]));
        let (this, next) = rest.split_at_checked(total).ok_or(invalid)?;
        if value == configuration {
            break this;
        }
        if total == 0 {
            return Err(invalid);
        }
        rest = next;
    };
    // An endpoint number has four bits, in two directions.
    let mut endpoints = fallible::vec(32)?;
    let mut selected = false;
    let mut rest = body;
    while let Some((&length, _)) = rest.split_first() {
        let Some((this, next)) = rest.split_at_checked(usize::from(length)).filter(|_| length >= 2)
        else {
            break;
        };
        match *this {
            [_, 4, number, alternate, ..] => selected = number == interface && alternate == 0,
            [_, 5, address, attributes, low, high, ..] if selected && attributes & 3 == 2 => {
                let packet = u16::from_le_bytes([low, high]) & 0x7ff;
                if packet != 0 && endpoints.len() < endpoints.capacity() {
                    endpoints.push(UsbEndpoint { address, packet });
                }
            }
            _ => {}
        }
        rest = next;
    }
    if endpoints.is_empty() { Err(invalid) } else { Ok(endpoints) }
}

#[cfg(test)]
#[path = "../tests/unit/linux/usb.rs"]
mod tests;

#[cfg(test)]
#[cfg(not(miri))]
#[path = "../tests/kernel/linux/usb.rs"]
mod kernel_tests;
