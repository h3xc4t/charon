//! `I2cControl` on the Linux `i2c-stub` adapter: queries and selection run
//! inline, SMBus transactions on the pool.
//!
//! The fixture is the kernel's SMBus stub with chips at `0x50` and `0x52`,
//! and a client registered at `0x52`, readable by the test user:
//!
//! ```sh
//! sudo modprobe i2c-dev
//! sudo modprobe i2c-stub chip_addr=0x50,0x52
//! echo "dummy 0x52" | sudo tee /sys/bus/i2c/devices/i2c-N/new_device
//! sudo chmod a+rw /dev/i2c-N
//! ```
//!
//! Without it the tests return early, unless `CHARON_I2C_STUB` is set,
//! which makes a missing fixture a failure.

use super::*;
use crate::op::{I2cAddress, I2cControl, Smbus, SmbusBit};
use std::os::fd::AsFd;

/// `I2C_FUNC_SMBUS_BYTE_DATA | I2C_FUNC_SMBUS_WORD_DATA` (`linux/i2c.h`).
const BYTE_AND_WORD_DATA: u32 = 0x0018_0000;
/// `I2C_FUNC_I2C`: plain I²C messages, which the stub lacks.
const PLAIN_I2C: u32 = 0x0000_0001;

const CHIP: u8 = 0x50;
const CLAIMED: u8 = 0x52;
const ABSENT: u8 = 0x51;

/// The stub adapter's `/dev/i2c-N`, opened read-write, or `None` when the
/// fixture is missing and not required.
fn stub() -> Option<OwnedFd> {
    let found = std::fs::read_dir("/sys/class/i2c-dev").ok().and_then(|entries| {
        entries.flatten().find(|entry| {
            std::fs::read_to_string(entry.path().join("name"))
                .is_ok_and(|name| name.trim() == "SMBus stub driver")
        })
    });
    let Some(entry) = found else {
        assert!(std::env::var_os("CHARON_I2C_STUB").is_none(), "no i2c-stub adapter");
        return None;
    };
    let path = std::path::Path::new("/dev").join(entry.file_name());
    let file = std::fs::OpenOptions::new().read(true).write(true).open(path);
    Some(OwnedFd::from(file.expect("open the i2c-stub adapter")))
}

const fn address(value: u8) -> I2cAddress {
    I2cAddress::new(value).expect("7-bit address")
}

/// Every primary, with `Inline` active for queries and selection.
fn with_inline() -> Vec<BackendMask> {
    ALL.iter().map(|backends| backends.union(BackendMask::INLINE)).collect()
}

fn every_mask() -> Vec<BackendMask> {
    let mut masks = ALL.to_vec();
    masks.extend(with_inline());
    masks
}

fn control<'e>(
    engine: &mut Engine<'e, Heap>,
    target: TargetDescriptor<'e, '_>,
    control: I2cControl,
) -> TerminalOutcome {
    let _ticket = engine.submit(SyscallOp::I2cControl { target, control }).expect("submit");
    let done = only(engine);
    assert!(matches!(done.done, Done::I2cControl), "{:?}", done.done);
    done.outcome
}

#[test]
fn addresses_are_seven_bit() {
    assert_eq!(I2cAddress::new(0x7f).map(I2cAddress::get), Some(0x7f));
    assert_eq!(I2cAddress::new(0x80), None);
}

/// The stub reports SMBus byte and word data, and no plain I²C messages.
#[test]
fn functions_report_the_adapter_bits() {
    let Some(adapter) = stub() else { return };
    each(&every_mask(), |engine| {
        let TerminalOutcome::Completed(bits) =
            control(engine, adapter.as_fd().into(), I2cControl::Functions)
        else {
            panic!("functions");
        };
        assert_eq!(bits & BYTE_AND_WORD_DATA, BYTE_AND_WORD_DATA, "{bits:#x}");
        assert_eq!(bits & PLAIN_I2C, 0, "{bits:#x}");
    });
}

/// Bytes and words written to the stub's registers read back; a send byte
/// moves the stub's pointer, which a receive byte then reads.
#[test]
fn smbus_transactions_round_trip() {
    let Some(adapter) = stub() else { return };
    each(&every_mask(), |engine| {
        let target = || adapter.as_fd().into();
        let mut run = |c| control(engine, target(), c);
        assert_eq!(run(I2cControl::Select(address(CHIP))), TerminalOutcome::Completed(0));
        assert_eq!(
            run(I2cControl::Smbus(Smbus::Quick(SmbusBit::Write))),
            TerminalOutcome::Completed(0)
        );
        let write = Smbus::WriteByte { command: 5, value: 0x42 };
        assert_eq!(run(I2cControl::Smbus(write)), TerminalOutcome::Completed(0));
        let read = Smbus::ReadByte { command: 5 };
        assert_eq!(run(I2cControl::Smbus(read)), TerminalOutcome::Completed(0x42));
        let write = Smbus::WriteWord { command: 6, value: 0xbeef };
        assert_eq!(run(I2cControl::Smbus(write)), TerminalOutcome::Completed(0));
        let read = Smbus::ReadWord { command: 6 };
        assert_eq!(run(I2cControl::Smbus(read)), TerminalOutcome::Completed(0xbeef));
        assert_eq!(run(I2cControl::Smbus(Smbus::SendByte(5))), TerminalOutcome::Completed(0));
        assert_eq!(run(I2cControl::Smbus(Smbus::ReceiveByte)), TerminalOutcome::Completed(0x42));
    });
}

/// Selecting an address with no device succeeds; a transaction then fails
/// with an uncertain effect, as any failed transaction does.
#[test]
fn an_absent_device_fails_the_transaction() {
    let Some(adapter) = stub() else { return };
    each(&every_mask(), |engine| {
        let select = I2cControl::Select(address(ABSENT));
        assert_eq!(control(engine, adapter.as_fd().into(), select), TerminalOutcome::Completed(0));
        let read = I2cControl::Smbus(Smbus::ReadByte { command: 0 });
        core::assert_matches!(
            control(engine, adapter.as_fd().into(), read),
            TerminalOutcome::Failed { error, effect: FailureEffect::Uncertain }
                if error.os_code() == libc::ENODEV || error.os_code() == libc::ENXIO
        );
    });
}

/// An address a kernel client holds is refused with no effect: charon never
/// takes it by force (`I2C_SLAVE_FORCE`).
#[test]
fn a_claimed_address_is_refused() {
    let Some(adapter) = stub() else { return };
    each(&every_mask(), |engine| {
        let outcome = control(engine, adapter.as_fd().into(), I2cControl::Select(address(CLAIMED)));
        core::assert_matches!(
            outcome,
            TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                if error.os_code() == libc::EBUSY
        );
    });
}

/// A registered adapter is controlled through its id; a stale id is
/// refused intact.
#[test]
fn registered_adapters_are_controlled_by_id() {
    let Some(adapter) = stub() else { return };
    each(&every_mask(), |engine| {
        let id = engine.register(adapter.try_clone().expect("dup")).expect("register").id();
        assert!(matches!(
            control(engine, id.into(), I2cControl::Functions),
            TerminalOutcome::Completed(_)
        ));
        drop(engine.unregister(id).expect("unregister"));
        let rejected = engine
            .submit(SyscallOp::I2cControl { target: id.into(), control: I2cControl::Functions })
            .expect_err("stale id");
        assert_eq!(rejected.error.kind(), ErrorKind::BadDescriptor);
        core::assert_matches!(rejected.op, SyscallOp::I2cControl { .. });
    });
}

/// A descriptor that is not an adapter fails with no effect, inline or on
/// the pool, and so does a transaction on it.
#[test]
fn other_descriptors_fail_with_no_effect() {
    each(&every_mask(), |engine| {
        let (reader, _writer) = rustix::pipe::pipe().expect("pipe");
        let outcome = control(engine, reader.as_fd().into(), I2cControl::Functions);
        core::assert_matches!(
            outcome,
            TerminalOutcome::Failed { error, effect: FailureEffect::NoEffect }
                if error.os_code() == libc::ENOTTY
        );
        let outcome = control(engine, reader.as_fd().into(), I2cControl::Smbus(Smbus::ReceiveByte));
        core::assert_matches!(
            outcome,
            TerminalOutcome::Failed { error, .. } if error.os_code() == libc::ENOTTY
        );
    });
}
