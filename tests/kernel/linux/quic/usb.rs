//! QUIC over a pair of USB bulk endpoints, one packet per transfer. The device end is a
//! `FunctionFS` gadget, whose files move one transfer per call.
//!
//! `CHARON_USB_HOST` names the device node of the gadget as its host sees it, and
//! `CHARON_USB_GADGET` the mounted `FunctionFS` with `ep1` (to the host) and `ep2` (from it).

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use rustix::event::{PollFd, PollFlags, Timespec, poll};

use super::{LocalMode, exchange_between};
use crate::quic::{Carrier, Local};
use crate::usb::{UsbBulk, UsbDirection, UsbSetup};

struct Link {
    host: UsbBulk,
    to_host: File,
    from_host: File,
}

/// Bytes that both ends of a link can take at once. More than a QUIC packet.
const BUFFER: usize = 4096;

/// Wait for one transfer of the host and copy its data.
fn finish(host: &mut UsbBulk, out: &mut [u8]) -> usize {
    let limit = Timespec { tv_sec: 5, tv_nsec: 0 };
    let mut ready = [PollFd::new(&*host, PollFlags::OUT)];
    assert_eq!(poll(&mut ready, Some(&limit)).expect("poll"), 1, "no transfer finished");
    let done = host.next_completed().expect("reap").expect("one");
    done.result.expect("transfer");
    out.get_mut(..done.data.len()).expect("room").copy_from_slice(done.data);
    done.data.len()
}

impl Link {
    /// Carry one packet. A transfer ends at a packet that is not full, so one that fills its
    /// last USB packet needs an empty one after it.
    fn cross(&mut self, from_host: bool, packet: &[u8], out: &mut [u8]) -> usize {
        let Self { host, to_host, from_host: device } = self;
        if from_host {
            let endpoint = host.endpoint(UsbDirection::Out).expect("out");
            let full = packet.len().is_multiple_of(endpoint.packet_size().into());
            let _ = host.send(endpoint, packet).expect("send");
            if full {
                let _ = host.send(endpoint, &[]).expect("empty packet");
            }
            let mut buffer = [0; BUFFER];
            let len = device.read(&mut buffer).expect("device read");
            let data = buffer.get(..len).expect("read bytes");
            out.get_mut(..len).expect("room").copy_from_slice(data);
            for _ in 0..=usize::from(full) {
                assert_eq!(finish(host, &mut []), 0);
            }
            return len;
        }
        let endpoint = host.endpoint(UsbDirection::In).expect("in");
        let _ = host.receive(endpoint).expect("receive");
        assert_eq!(to_host.write(packet).expect("device write"), packet.len());
        if packet.len().is_multiple_of(endpoint.packet_size().into()) {
            assert_eq!(to_host.write(&[]).expect("empty packet"), 0);
        }
        finish(host, out)
    }
}

#[test]
#[ignore = "requires CHARON_USB_HOST=<node of a gadget> and CHARON_USB_GADGET=<its FunctionFS>"]
fn quic_over_usb_bulk_endpoints() {
    let path = |name| PathBuf::from(std::env::var_os(name).expect(name));
    let setup = UsbSetup { interface: 0, transfers: 2, buffer_size: 4096 };
    let open = |file: &Path, write: bool| {
        File::options().read(!write).write(write).open(file).expect("endpoint file")
    };
    let gadget = path("CHARON_USB_GADGET");
    let mut link = Link {
        host: UsbBulk::open(&path("CHARON_USB_HOST"), setup).expect("open"),
        to_host: open(&gadget.join("ep1"), true),
        from_host: open(&gadget.join("ep2"), false),
    };

    // Around the packet sizes of full, high and super speed.
    let bytes: Vec<u8> = (0..=u8::MAX).cycle().take(1200).collect();
    for from_host in [true, false] {
        for len in [1, 63, 64, 65, 511, 512, 513, 1024, 1200] {
            let mut out = [0; BUFFER];
            let got = link.cross(from_host, &bytes[..len], &mut out);
            assert_eq!(out[..got], bytes[..len], "{len} bytes, from the host: {from_host}");
        }
    }

    exchange_between((1, 2), LocalMode::Record, record, record, |forward, packet, out| {
        link.cross(forward, packet, out)
    });
}

fn record<P: Clone + Eq + core::fmt::Debug>(carrier: Carrier<P>) -> Local<P> {
    Local::new(carrier, LocalMode::Record).expect("record")
}
