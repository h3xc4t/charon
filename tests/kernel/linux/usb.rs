//! Bulk transfers with devices that QEMU emulates, unbound from their kernel drivers.
//! `CHARON_USB_STORAGE` names the node of a `usb-storage` device and `CHARON_USB_SERIAL` that
//! of a `usb-serial` device, which stays silent while its other end sends nothing.

use core::time::Duration;
use std::path::PathBuf;
use std::time::Instant;

use super::*;

const SETUP: UsbSetup = UsbSetup { interface: 0, transfers: 2, buffer_size: 4096 };

fn node(name: &str) -> PathBuf {
    std::env::var_os(name).expect(name).into()
}

/// Wait for one transfer and return its result, count and data.
fn finish(device: &mut UsbBulk, id: UsbTransferId) -> (Result<(), Error>, u32, Vec<u8>) {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let limit = Timespec { tv_sec: 5, tv_nsec: 0 };
    let mut ready = [PollFd::new(&*device, PollFlags::OUT)];
    assert_eq!(poll(&mut ready, Some(&limit)).expect("poll"), 1, "no transfer finished");
    let done = device.next_completed().expect("reap").expect("one");
    assert_eq!(done.id, id);
    (done.result, done.transferred, done.data.to_vec())
}

/// A bulk-only command block that asks for `length` bytes with a 6-byte SCSI command.
fn command(tag: u32, length: u32, scsi: [u8; 6]) -> [u8; 31] {
    let mut block = [0; 31];
    block[..4].copy_from_slice(b"USBC");
    block[4..8].copy_from_slice(&tag.to_le_bytes());
    block[8..12].copy_from_slice(&length.to_le_bytes());
    block[12] = 0x80;
    block[14] = 6;
    block[15..21].copy_from_slice(&scsi);
    block
}

#[test]
#[ignore = "requires CHARON_USB_STORAGE=<node of an emulated USB stick> without a driver"]
fn inquiries_and_a_stall_cross_the_bulk_endpoints() {
    const INQUIRY: [u8; 6] = [0x12, 0, 0, 0, 36, 0];
    let mut device = UsbBulk::open(&node("CHARON_USB_STORAGE"), SETUP).expect("open");
    let input = device.endpoint(UsbDirection::In).expect("in");
    let output = device.endpoint(UsbDirection::Out).expect("out");
    for tag in 1..=3 {
        let sent = device.send(output, &command(tag, 36, INQUIRY)).expect("command");
        let (result, count, data) = finish(&mut device, sent);
        assert_eq!((result, count, data.len()), (Ok(()), 31, 0));

        // The answer is shorter than the buffer and ends the transfer.
        let answer = device.receive(input).expect("answer");
        let (result, count, data) = finish(&mut device, answer);
        assert_eq!((result, count, data.len()), (Ok(()), 36, 36));
        assert_eq!(&data[8..12], b"QEMU");

        let status = device.receive(input).expect("status");
        let (result, _, data) = finish(&mut device, status);
        assert_eq!(result, Ok(()));
        assert_eq!((&data[..4], &data[4..8]), (&b"USBS"[..], &tag.to_le_bytes()[..]));
        assert_eq!(data[12], 0, "SCSI status");

        // Without a command there is nothing to read: the device stalls the endpoint.
        let early = device.receive(input).expect("early");
        let (result, count, _) = finish(&mut device, early);
        assert_eq!((result.expect_err("stall").os_code(), count), (libc::EPIPE, 0));
        device.clear_halt(input).expect("clear");
    }
}

#[test]
#[ignore = "requires CHARON_USB_SERIAL=<node of an emulated USB serial adapter> without a driver"]
fn limits_cancellation_and_drop_leave_the_interface_usable() {
    let mut device = UsbBulk::open(&node("CHARON_USB_SERIAL"), SETUP).expect("open");
    let input = device.endpoint(UsbDirection::In).expect("in");
    let output = device.endpoint(UsbDirection::Out).expect("out");
    assert!(device.next_completed().expect("reap").is_none());

    let kind = |result: Result<UsbTransferId, Error>| result.expect_err("refused").kind();
    assert_eq!(kind(device.send(input, b"x")), ErrorKind::InvalidInput);
    assert_eq!(kind(device.receive(output)), ErrorKind::InvalidInput);
    assert_eq!(kind(device.send(output, &[0; 4097])), ErrorKind::InvalidInput);

    // Both wait, since the device is silent.
    let first = device.receive(input).expect("first");
    let second = device.receive(input).expect("second");
    assert_eq!(kind(device.receive(input)), ErrorKind::Busy);
    let start = Instant::now();
    device.cancel(second).expect("cancel");
    let (result, count, _) = finish(&mut device, second);
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(result.expect_err("canceled").kind(), ErrorKind::Canceled);
    assert_eq!(count, 0);
    assert_eq!(device.cancel(second).expect_err("taken").kind(), ErrorKind::NotFound);
    let third = device.receive(input).expect("the slot is free again");
    assert_ne!(third, second);

    // One owner at a time; dropping it with transfers in flight releases the interface.
    assert_eq!(
        UsbBulk::open(&node("CHARON_USB_SERIAL"), SETUP).expect_err("claimed").os_code(),
        libc::EBUSY
    );
    device.cancel(first).expect("cancel");
    drop(device);
    let mut device = UsbBulk::open(&node("CHARON_USB_SERIAL"), SETUP).expect("open again");
    let sent = device.send(output, &[7; 200]).expect("send");
    let (result, count, _) = finish(&mut device, sent);
    assert_eq!((result, count), (Ok(()), 200));
    let small = UsbSetup { buffer_size: 8, ..SETUP };
    drop(device);
    assert_eq!(
        UsbBulk::open(&node("CHARON_USB_SERIAL"), small).expect_err("small").kind(),
        ErrorKind::InvalidInput
    );
}

#[test]
#[ignore = "requires CHARON_USB_UNPLUG=<node of an emulated USB serial adapter> to unplug within 30 s"]
fn unplugging_ends_the_waiting_transfers() {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let mut device = UsbBulk::open(&node("CHARON_USB_UNPLUG"), SETUP).expect("open");
    let input = device.endpoint(UsbDirection::In).expect("in");
    let waiting = [(); 2].map(|()| device.receive(input).expect("receive"));
    let limit = Timespec { tv_sec: 30, tv_nsec: 0 };
    let mut ready = [PollFd::new(&device, PollFlags::OUT)];
    assert_eq!(poll(&mut ready, Some(&limit)).expect("poll"), 1, "still plugged in");
    let mut ended = Vec::new();
    let gone = loop {
        match device.next_completed() {
            Ok(Some(done)) => {
                assert!(done.result.is_err());
                ended.push(done.id);
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(error) => break error,
        }
    };
    assert_eq!(gone.os_code(), libc::ENODEV);
    assert_eq!(ended, waiting);
}
