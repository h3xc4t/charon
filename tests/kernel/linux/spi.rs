//! SPI transactions in a controller's own loopback. `CHARON_SPI=/dev/spidev0.0` names the
//! device. Nothing may be connected to the controller's pins: clock, data and chip select
//! move. On a Raspberry Pi 5, `/dev/spidev10.0` holds the boot firmware: never use it.

use std::os::fd::OwnedFd;

use super::*;

fn config(mode: SpiMode) -> SpiConfig {
    SpiConfig {
        mode,
        bit_order: SpiBitOrder::MsbFirst,
        input: SpiInput::Loopback,
        max_speed: NonZeroU32::new(1_000_000).expect("nonzero"),
    }
}

fn open(path: &str) -> OwnedFd {
    std::fs::File::options().read(true).write(true).open(path).expect("open").into()
}

fn device(mode: SpiMode) -> SpiDevice {
    let path = std::env::var("CHARON_SPI").expect("CHARON_SPI");
    assert_ne!(path, "/dev/spidev10.0", "the boot firmware of a Raspberry Pi 5");
    SpiDevice::new(open(&path), config(mode)).expect("loopback")
}

#[test]
fn other_descriptors_are_refused_and_returned() {
    let file: OwnedFd = std::fs::File::open("Cargo.toml").expect("open").into();
    for descriptor in [open("/dev/null"), file] {
        let (error, descriptor) =
            SpiDevice::new(descriptor, config(SpiMode::Mode0)).expect_err("no spidev");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        rustix::fs::fstat(&descriptor).expect("still open");
    }
}

#[test]
#[ignore = "requires CHARON_SPI=<device> with nothing connected"]
fn loopback_returns_what_was_sent() {
    let send: Vec<u8> = (0..=u8::MAX).cycle().take(4096).collect();
    for mode in [SpiMode::Mode0, SpiMode::Mode1, SpiMode::Mode2, SpiMode::Mode3] {
        let device = device(mode);
        for len in [1, 2, 63, 64, 65, 4096] {
            let send = send.get(..len).expect("length");
            let mut receive = [0xEE; 4096];
            let receive = receive.get_mut(..len).expect("length");
            let data = SpiData::Exchange { send, receive: &mut *receive };
            device.transact(&mut [data.into()]).expect("transact");
            assert_eq!(receive, send);
        }
    }
}

#[test]
#[ignore = "requires CHARON_SPI=<device> with nothing connected"]
fn segments_run_in_order_and_reads_send_zeros() {
    let device = device(SpiMode::Mode0);
    let (mut first, mut zeros, mut last) = ([0; 4], [0xEE; 5], [0; 2]);
    device
        .transact(&mut [
            SpiData::Write(&[0xFF; 9]).into(),
            SpiSegment {
                data: SpiData::Exchange { send: &[1, 2, 3, 4], receive: &mut first },
                delay_micros: 10,
                then: SpiSelect::Pulse,
            },
            SpiData::Read(&mut zeros).into(),
            SpiData::Exchange { send: &[5, 6], receive: &mut last }.into(),
        ])
        .expect("transact");
    assert_eq!((first, zeros, last), ([1, 2, 3, 4], [0; 5], [5, 6]));
}

#[test]
#[ignore = "requires CHARON_SPI=<device> with nothing connected"]
fn too_long_a_transaction_moves_nothing() {
    let device = device(SpiMode::Mode0);
    let send = alloc::vec![7; 1 << 20];
    let error = device.transact(&mut [SpiData::Write(&send).into()]).expect_err("length");
    assert_eq!(error.os_code(), libc::EMSGSIZE);
    let mut receive = [0; 1];
    device
        .transact(&mut [SpiData::Exchange { send: &[9], receive: &mut receive }.into()])
        .expect("still usable");
    assert_eq!(receive, [9]);
}
