//! The functions that start operations one after another.

use alloc::vec::Vec;
use core::time::Duration;
use std::sync::{Mutex, PoisonError};

use super::{Inner, charon_engine, charon_error, guarded, host, invalid, submit};
use crate::fallible;
use crate::host::{HostError, Operation, Step};

/// Collect an operation, which nothing starts yet.
pub(super) fn add(
    steps: &Mutex<Vec<Step>>,
    operation: Operation,
    tag: u64,
) -> Result<(), HostError> {
    let mut steps = steps.lock().unwrap_or_else(PoisonError::into_inner);
    steps.try_reserve(1).map_err(|_| fallible::NO_MEMORY)?;
    steps.push((operation, tag));
    Ok(())
}

/// Create a chain, which collects operations that then run one after another. Pass it instead of
/// the engine to the functions that start an operation: they take their data and the tag, and write
/// 0 to `*operation`. Other functions refuse it with CHARON_ERROR_INVALID_INPUT. Then call
/// charon_chain_submit(). Release the chain with charon_engine_free().
///
/// # Safety
///
/// `chain` is null or writable.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_chain_new(chain: *mut *mut charon_engine) -> charon_error {
    guarded(|| {
        if chain.is_null() {
            return Err(invalid());
        }
        let room = fallible::room()?;
        let made = charon_engine(Inner::Chain(Mutex::new(Vec::new())));
        let made = Box::into_raw(Box::write(room, made));
        // SAFETY: not null, and writable as the caller promises.
        unsafe { chain.write(made) };
        Ok(())
    })
}

/// Start the operations of a chain. Each starts once the one before it has completed in full. If
/// one fails, is canceled or moves less than asked, the later ones end with CHARON_CANCELED and
/// have no effect. Each has a completion of its own, with its tag. With io_uring, one that is canceled
/// while it waits can end only after the one before it. `count` is how many operations
/// the chain has, at most 64, and their numbers go to `operations` in the same order.
///
/// Either all are accepted, or none is and nothing starts. The chain is empty after both.
///
/// A chain can have the operations on open files, sockets, devices, reserved memory and words, those
/// on paths and charon_sleep(), whose end counts as a failure. It refuses with
/// CHARON_ERROR_UNSUPPORTED what opens, closes or passes a file, streams, child processes, signals,
/// computing, charon_read_vectored(), charon_offload(), addresses of Unix sockets, and on Windows
/// what has a path.
///
/// # Safety
///
/// `engine` and `chain` are null or valid, and no thread releases them during the call.
/// `operations` is null or writable for `count` numbers.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_chain_submit(
    engine: *const charon_engine,
    chain: *const charon_engine,
    operations: *mut u64,
    count: usize,
) -> charon_error {
    guarded(|| {
        // SAFETY: as the caller promises.
        let Some(charon_engine(Inner::Chain(steps))) = (unsafe { chain.as_ref() }) else {
            return Err(invalid());
        };
        let steps = core::mem::take(&mut *steps.lock().unwrap_or_else(PoisonError::into_inner));
        // SAFETY: as the caller promises.
        let host = unsafe { host(engine) }?;
        if operations.is_null() || steps.len() != count {
            return Err(invalid());
        }
        let ids = host.submit_chain(steps)?;
        for (index, id) in ids.into_iter().enumerate() {
            // SAFETY: there are `count` operations, and the caller promises as many numbers.
            let place = unsafe { operations.add(index) };
            // SAFETY: writable as the caller promises.
            unsafe { place.write(id.0) };
        }
        Ok(())
    })
}

/// Bound the operation before it in a chain of these two: cancel it unless it ends within the time.
/// This one completes if the time ran out, and is canceled if not. Only io_uring can do this. Other
/// engines refuse the chain with CHARON_ERROR_UNSUPPORTED, and also io_uring for some operations,
/// such as charon_sync() and charon_stat(). CHARON_ERROR_INVALID_INPUT elsewhere than as the second
/// of two.
///
/// # Safety
///
/// As for charon_read().
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_deadline(
    engine: *const charon_engine,
    duration_ns: u64,
    tag: u64,
    operation: *mut u64,
) -> charon_error {
    let deadline = || Ok(Operation::Deadline(Duration::from_nanos(duration_ns)));
    // SAFETY: as the caller promises.
    unsafe { submit(engine, tag, operation, deadline) }
}

/// As charon_cancel(), for every operation with this tag. An operation of a chain has no number for
/// the caller until charon_chain_submit() returns, but a tag. Streams go on.
///
/// # Safety
///
/// `engine` is null or an engine that no thread releases during the call.
#[unsafe(no_mangle)]
#[must_use]
pub unsafe extern "C" fn charon_cancel_tag(engine: *const charon_engine, tag: u64) -> charon_error {
    guarded(|| {
        // SAFETY: as the caller promises.
        unsafe { host(engine) }?.cancel_tag(tag)
    })
}
