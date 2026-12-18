//! Linux CPU-backed sparse memory. A private memfd is the second access
//! path, while the host accesses fixed mappings in a reservation.

use core::num::NonZeroU32;
use core::ptr::NonNull;
use std::os::fd::{AsFd, OwnedFd};

use rustix::fs::{FallocateFlags, MemfdFlags, SealFlags};
use rustix::mm::{Advice, MsyncFlags};

use super::{Granule, Operation, Stable, Transaction};
use crate::buf::Protection;
use crate::cookie::CompletionCookie;
use crate::error::{Error, ErrorKind};
use crate::op::{CancelEffect, FailureEffect, TerminalOutcome};
use crate::slab::GranuleOrder;
use crate::state::KernelOnly;
use crate::sys::{self, RawRange};
use crate::vm::{Change, Ended, Reservation, View, span};

/// One operation over whole granules of [`CpuMemory`]. The host uses the
/// shared mapping; the device side uses positional I/O on the same memfd.
#[derive(Debug)]
pub enum CpuOperation<'a> {
    /// Back an unbound span. Its contents are logically uninitialized.
    Bind,
    /// Remove a binding and release its file blocks.
    Unbind,
    /// Copy current host bytes into this buffer.
    HostRead(&'a mut [u8]),
    /// Replace every byte in the span from this buffer.
    HostWriteAll(&'a [u8]),
    /// Publish host writes to the second access path.
    Flush,
    /// Copy published bytes through positional file I/O.
    DeviceRead(&'a mut [u8]),
    /// Replace every byte through positional file I/O.
    DeviceWriteAll(&'a [u8]),
    /// Make device writes available to the host.
    Invalidate,
}

impl CpuOperation<'_> {
    const fn kind(&self) -> Operation {
        match self {
            Self::Bind => Operation::Bind,
            Self::Unbind => Operation::Unbind,
            Self::HostRead(_) => Operation::HostRead,
            Self::HostWriteAll(_) => Operation::HostWriteAll,
            Self::Flush => Operation::Flush,
            Self::DeviceRead(_) => Operation::DeviceRead,
            Self::DeviceWriteAll(_) => Operation::DeviceWriteAll,
            Self::Invalidate => Operation::Invalidate,
        }
    }

    const fn buffer_len(&self) -> Option<usize> {
        match self {
            Self::HostRead(buf) | Self::DeviceRead(buf) => Some(buf.len()),
            Self::HostWriteAll(buf) | Self::DeviceWriteAll(buf) => Some(buf.len()),
            Self::Bind | Self::Unbind | Self::Flush | Self::Invalidate => None,
        }
    }
}

/// Sparse host-visible memory backed by a private Linux memfd. Both access
/// paths are coherent CPU operations. Flush and invalidate enforce the
/// visibility protocol without exposing a descriptor or a mapping to callers.
///
/// Operations are staged with an exclusive borrow and run synchronously on
/// completion. This route does not establish hardware DMA visibility.
#[derive(Debug)]
pub struct CpuMemory {
    reservation: Reservation<KernelOnly>,
    file: OwnedFd,
    table: Box<[Granule]>,
    generation: u16,
}

impl CpuMemory {
    /// Reserve `count` granules of `2^order` bytes and create an initially
    /// sparse file of the same size.
    ///
    /// # Errors
    /// Invalid granule shape, missing safe mapping support, or an OS or
    /// allocation error. Linux file-size
    /// limits also follow [`crate::process::ProcessControlBlock::ignore_file_size_signal`].
    pub fn new(order: GranuleOrder, count: u32) -> Result<Self, Error> {
        #[cfg(not(miri))]
        if !sys::os::names() || !sys::os::populates() {
            return Err(Error::new(ErrorKind::Unsupported));
        }
        let reservation = Reservation::with_access(order, count)?;
        let (_, len) = span(order, count, 0, count).ok_or(Error::new(ErrorKind::InvalidInput))?;
        let size = u64::try_from(len).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        let slots = usize::try_from(count).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
        let table = crate::fallible::boxed_slice(slots, |_| Granule::Stable(Stable::Unbound))?;
        let flags = MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING;
        let file = rustix::fs::memfd_create("charon-sparse", flags)?;
        rustix::fs::ftruncate(&file, size)?;
        rustix::fs::fcntl_add_seals(&file, SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL)?;
        Ok(Self { reservation, file, table, generation: 0 })
    }

    /// Stage an operation, reserving its whole span before any native work.
    /// A span must fit in `u32` bytes. Dropping or canceling the pending
    /// operation restores its original state.
    ///
    /// # Errors
    /// Invalid range, buffer length, visibility transition or poisoned span.
    /// A forgotten pending operation leaves its granules busy.
    pub fn submit<'a>(
        &'a mut self,
        first: u32,
        count: NonZeroU32,
        operation: CpuOperation<'a>,
    ) -> Result<Pending<'a>, Error> {
        let core = &self.reservation.core;
        let invalid = Error::new(ErrorKind::InvalidInput);
        let (offset, len) = span(core.granule, core.count, first, count.get()).ok_or(invalid)?;
        let bytes = u32::try_from(len).map_err(|_| invalid)?;
        if operation.buffer_len().is_some_and(|actual| actual != len) {
            return Err(invalid);
        }
        let offset64 = u64::try_from(offset).map_err(|_| invalid)?;
        let ptr = NonNull::new(core.base.as_ptr().wrapping_add(offset)).ok_or(invalid)?;
        let range = RawRange { ptr, len, tag: core.tag() };
        let cookie = CompletionCookie::DEFAULT.with_generation(self.generation);
        let transaction =
            Transaction::begin(&mut self.table, first, count, operation.kind(), true, cookie)
                .map_err(Error::new)?;
        self.generation = self.generation.wrapping_add(1);
        Ok(Pending {
            memory: self,
            transaction: Some(transaction),
            operation,
            range,
            offset: offset64,
            bytes,
        })
    }

    fn change(
        &mut self,
        transaction: &Transaction,
        range: RawRange,
        offset: u64,
        change: Change,
        bytes: u32,
    ) -> TerminalOutcome {
        let binding = match change {
            Change::Map => true,
            Change::Unmap => false,
            Change::Commit | Change::Decommit => {
                return failed(Error::new(ErrorKind::InvalidInput), FailureEffect::NoEffect);
            }
        };
        let core = &self.reservation.core;
        let first = transaction.first;
        let count = transaction.count;
        if let Err(error) = core.check(first, count, change) {
            return failed(error, FailureEffect::NoEffect);
        }
        core.begin(first, count);
        let result = if binding {
            // SAFETY: this exclusive transaction owns the reserved span;
            // the private fixed-size memfd is held by memory. Populate
            // every page before the host may load from the mapping.
            match unsafe {
                sys::os::map_file(
                    range,
                    self.file.as_fd(),
                    offset,
                    View::Cpu(Protection::ReadWrite),
                )
            } {
                Ok(_) => TerminalOutcome::Completed(0),
                Err((error, sys::os::Left::Reserved)) => failed(error, FailureEffect::NoEffect),
                Err((error, sys::os::Left::Unknown)) => failed(error, FailureEffect::Uncertain),
            }
        } else {
            // SAFETY: this exclusive transaction owns the mapped span;
            // no references or native operations can still use it.
            native(unsafe { sys::os::unmap_file(range) }.map(|_| ()))
        };
        core.end(first, count, change, Ended::from(result));
        let release = matches!(
            (change, result),
            (Change::Unmap, TerminalOutcome::Completed(_))
                | (Change::Map, TerminalOutcome::Failed { effect: FailureEffect::NoEffect, .. })
        );
        if release {
            // Return file blocks after unmapping or a failed bind that
            // left the address span reserved. Populate may have backed holes.
            let flags = FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE;
            if let Err(error) = rustix::fs::fallocate(&self.file, flags, offset, u64::from(bytes)) {
                return failed(error.into(), FailureEffect::Uncertain);
            }
        }
        result
    }
}

/// A staged sparse operation. Its memory and operation buffer stay borrowed
/// until cancellation or completion. A dropped staged operation performs no
/// native work.
#[derive(Debug)]
#[must_use]
pub struct Pending<'a> {
    memory: &'a mut CpuMemory,
    transaction: Option<Transaction>,
    operation: CpuOperation<'a>,
    range: RawRange,
    offset: u64,
    bytes: u32,
}

impl Pending<'_> {
    /// Run the native operation to its terminal outcome. Partial and uncertain
    /// failures poison the span, excluding it from further sparse operations.
    #[must_use]
    pub fn complete(mut self) -> TerminalOutcome {
        let Some(tx) = self.transaction.take() else {
            return failed(Error::new(ErrorKind::BadDescriptor), FailureEffect::NoEffect);
        };
        let address = self.range.ptr.as_ptr();
        let len = self.range.len;
        let result = match &mut self.operation {
            CpuOperation::Bind => {
                self.memory.change(&tx, self.range, self.offset, Change::Map, self.bytes)
            }
            CpuOperation::Unbind => {
                self.memory.change(&tx, self.range, self.offset, Change::Unmap, self.bytes)
            }
            CpuOperation::HostRead(buf) => {
                // SAFETY: admission requires initialized host-visible bytes;
                // the private mapping and exclusive transaction cover len.
                unsafe { core::ptr::copy_nonoverlapping(address, buf.as_mut_ptr(), len) };
                TerminalOutcome::Completed(self.bytes)
            }
            CpuOperation::HostWriteAll(buf) => {
                // SAFETY: the entire mapped span was populated at bind;
                // admission gives exclusive access and validates buf's length.
                unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr(), address, len) };
                TerminalOutcome::Completed(self.bytes)
            }
            CpuOperation::Flush => {
                // SAFETY: admission holds the entire mapped span until return.
                native(
                    unsafe { rustix::mm::msync(address.cast(), len, MsyncFlags::SYNC) }
                        .map_err(Error::from),
                )
            }
            CpuOperation::DeviceRead(buf) => {
                transfer(rustix::io::pread(&self.memory.file, &mut **buf, self.offset), self.bytes)
            }
            CpuOperation::DeviceWriteAll(buf) => {
                transfer(rustix::io::pwrite(&self.memory.file, buf, self.offset), self.bytes)
            }
            CpuOperation::Invalidate => {
                // SAFETY: the private mapped span is held exclusively and
                // all device writes have ended; discard only its page-table entries.
                native(
                    unsafe { rustix::mm::madvise(address.cast(), len, Advice::LinuxDontNeed) }
                        .map_err(Error::from),
                )
            }
        };
        self.settle(&tx, Ended::from(result));
        result
    }

    /// Cancel before native work starts, retaining the previous binding and
    /// visibility state.
    #[must_use]
    pub fn cancel(self) -> TerminalOutcome {
        TerminalOutcome::Canceled(CancelEffect::NoEffect)
    }

    #[expect(
        clippy::expect_used,
        reason = "the exclusive pending transaction owns this exact span and cookie"
    )]
    fn settle(&mut self, tx: &Transaction, ended: Ended) {
        tx.finish(&mut self.memory.table, tx.cookie, ended).expect("exclusive transaction");
    }
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if let Some(tx) = self.transaction.take() {
            self.settle(&tx, Ended::Undone);
        }
    }
}

const fn failed(error: Error, effect: FailureEffect) -> TerminalOutcome {
    TerminalOutcome::Failed { error, effect }
}

const fn native(result: Result<(), Error>) -> TerminalOutcome {
    match result {
        Ok(()) => TerminalOutcome::Completed(0),
        Err(error) => failed(error, FailureEffect::Uncertain),
    }
}

fn transfer(result: Result<usize, rustix::io::Errno>, expected: u32) -> TerminalOutcome {
    match result {
        Ok(bytes) => {
            let Ok(bytes) = u32::try_from(bytes) else {
                return failed(Error::new(ErrorKind::Other), FailureEffect::Uncertain);
            };
            match bytes.cmp(&expected) {
                core::cmp::Ordering::Equal => TerminalOutcome::Completed(bytes),
                core::cmp::Ordering::Less => {
                    let effect = NonZeroU32::new(bytes)
                        .map_or(FailureEffect::NoEffect, FailureEffect::Partial);
                    failed(Error::new(ErrorKind::Other), effect)
                }
                core::cmp::Ordering::Greater => {
                    failed(Error::new(ErrorKind::Other), FailureEffect::Uncertain)
                }
            }
        }
        Err(error) => failed(error.into(), FailureEffect::Uncertain),
    }
}

#[cfg(all(test, not(miri)))]
#[path = "../../../tests/kernel/linux/sparse.rs"]
mod tests;
