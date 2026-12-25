//! Reserved address space, whose granules get memory or a file behind them.
//!
//! A granule is a buffer of the engine. Its bytes never leave the engine's thread, so no caller can
//! reach them while the system uses them or after they are gone.

use core::cell::OnceCell;
use core::num::NonZeroU32;

use charon::buf::{Heap, IoBuf};
use charon::error::{Error, ErrorKind};
use charon::op::{Advice, Endpoint, SyscallOp};
use charon::slab::GranuleOrder;
use charon::state::{KernelOnly, Unsubmitted};
use charon::vm::{Reservation, VmId, VmRange, VmSlice};

use super::{FileId, Owner};

/// What the operations of the engine have as buffers.
pub(super) type Buffers<'r> = charon::buffer_set![Heap, VmSlice<'r>, VmSlice<'r, KernelOnly>];
pub(super) type Buffer<'r> = IoBuf<Buffers<'r>, Unsubmitted>;

/// The most reservations of one host. They stay until it is dropped.
pub const MAX_RESERVATIONS: usize = 16;

/// A reservation of one host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReservationId(pub u64);

/// What the granules of a reservation can have behind them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Backing {
    /// Memory, by [`MemoryOperation::Commit`].
    Memory,
    /// Parts of files, by [`MemoryOperation::Map`]. Only the system reads and writes them.
    Files,
}

/// Granules of a reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Granules {
    /// The reservation.
    pub reservation: ReservationId,
    /// The first granule.
    pub first: u32,
    /// How many.
    pub count: NonZeroU32,
}

/// The first bytes of one granule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Granule {
    /// The reservation.
    pub reservation: ReservationId,
    /// The granule.
    pub index: u32,
    /// How many of its bytes.
    pub len: usize,
}

/// An operation on reserved address space.
#[derive(Debug)]
pub enum MemoryOperation {
    /// Put memory behind granules. It reads as zero.
    Commit(Granules),
    /// Take the memory away again.
    Decommit(Granules),
    /// Map a file from an offset into granules.
    Map(Granules, FileId, u64),
    /// Take the file out again.
    Unmap(Granules),
    /// Tell the system how a whole granule will be used.
    Advise(ReservationId, u32, Advice),
    /// Copy bytes to the start of a granule.
    Write(ReservationId, u32, IoBuf<Heap, Unsubmitted>),
    /// Copy bytes out of a granule. The output is [`Output::Bytes`](super::Output::Bytes).
    Read(Granule),
    /// Read a file into a granule, from its start and at most until its end.
    ReadFile(ReservationId, u32, FileId, Option<u64>),
    /// Write a file from a granule.
    WriteFile(Granule, FileId, Option<u64>),
}

/// The address space itself, which outlives the engine.
#[derive(Debug)]
pub(super) enum Region {
    Memory(Reservation),
    Files(Reservation<KernelOnly>),
}

pub(super) type Regions = [OnceCell<Region>; MAX_RESERVATIONS];

impl Region {
    fn new(order: GranuleOrder, count: u32, backing: Backing) -> Result<Self, Error> {
        Ok(match backing {
            Backing::Memory => Self::Memory(Reservation::new(order, count)?),
            Backing::Files => Self::Files(Reservation::with_access(order, count)?),
        })
    }

    /// The start of a granule, until the buffer is dropped.
    fn take(&self, granule: u32, len: Option<usize>) -> Result<Buffer<'_>, Error> {
        let (taken, there) = match self {
            Self::Memory(memory) => (
                memory.take(granule).map(|slice| IoBuf::new(slice).widen()),
                memory.is_committed(granule),
            ),
            Self::Files(files) => (
                files.take(granule).map(|slice| IoBuf::new(slice).widen()),
                files.is_committed(granule),
            ),
        };
        let missing = if there { ErrorKind::Busy } else { ErrorKind::InvalidInput };
        let mut buffer: Buffer<'_> = taken.ok_or(Error::new(missing))?;
        let len = len.unwrap_or(buffer.capacity());
        if len == 0 || len > buffer.capacity() {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        buffer.set_len(len);
        Ok(buffer)
    }
}

/// A region and its number in the engine.
#[derive(Debug, Clone, Copy)]
pub(super) struct Registered<'env, 'r> {
    region: &'r Region,
    id: VmId<'env>,
}

impl<'env, 'r> Owner<'_, 'env, 'r> {
    pub(super) fn reserve_memory(
        &mut self,
        granule: usize,
        count: u32,
        backing: Backing,
    ) -> Result<ReservationId, Error> {
        if !granule.is_power_of_two() {
            return Err(Error::new(ErrorKind::InvalidInput));
        }
        let order = u8::try_from(granule.trailing_zeros()).ok().and_then(GranuleOrder::new);
        let order = order.ok_or(Error::new(ErrorKind::InvalidInput))?;
        let free = self.regions.get(self.registered.len()).ok_or(Error::new(ErrorKind::Busy))?;
        self.registered.try_reserve(1).map_err(|_| Error::new(ErrorKind::OutOfMemory))?;
        let new = Region::new(order, count, backing)?;
        let region = free.get_or_init(|| new);
        let id = match region {
            Region::Memory(memory) => self.engine.register_reservation(memory)?,
            Region::Files(files) => self.engine.register_reservation(files)?,
        };
        self.registered.push(Registered { region, id });
        // 0 is no reservation.
        Ok(ReservationId(u64::try_from(self.registered.len()).unwrap_or(u64::MAX)))
    }

    fn region(&self, reservation: ReservationId) -> Result<Registered<'env, 'r>, Error> {
        let index = reservation.0.checked_sub(1).and_then(|index| usize::try_from(index).ok());
        let found = index.and_then(|index| self.registered.get(index)).copied();
        found.ok_or(Error::new(ErrorKind::BadDescriptor))
    }

    fn range(&self, granules: Granules) -> Result<VmRange<'env>, Error> {
        let Granules { reservation, first, count } = granules;
        Ok(VmRange { region: self.region(reservation)?.id, first, count })
    }

    fn granule(&self, granule: Granule) -> Result<Buffer<'r>, Error> {
        self.region(granule.reservation)?.region.take(granule.index, Some(granule.len))
    }

    /// The operation of the engine, without any effect yet.
    pub(super) fn memory_op(
        &mut self,
        operation: MemoryOperation,
    ) -> Result<SyscallOp<'env, 'static, Buffers<'r>>, Error> {
        Ok(match operation {
            MemoryOperation::Commit(granules) => {
                SyscallOp::VmCommit { range: self.range(granules)? }
            }
            MemoryOperation::Decommit(granules) => {
                SyscallOp::VmDecommit { range: self.range(granules)? }
            }
            MemoryOperation::Map(granules, file, offset) => SyscallOp::MemMap {
                target: self.target(file)?,
                offset,
                range: self.range(granules)?,
                vouch: None,
            },
            MemoryOperation::Unmap(granules) => {
                SyscallOp::MemUnmap { range: self.range(granules)? }
            }
            MemoryOperation::Advise(reservation, granule, advice) => {
                let buf = self.region(reservation)?.region.take(granule, None)?;
                SyscallOp::MemAdvise { buf, advice, vouch: None }
            }
            MemoryOperation::Write(reservation, index, data) => {
                let to = self.granule(Granule { reservation, index, len: data.len() })?;
                copy(data.widen(), to)?
            }
            MemoryOperation::Read(granule) => {
                let to = IoBuf::try_heap(granule.len)?;
                copy(self.granule(granule)?, to.widen())?
            }
            MemoryOperation::ReadFile(reservation, granule, file, offset) => {
                let direct = self.direct_align(file)?.is_some();
                let mut buf = self.region(reservation)?.region.take(granule, None)?;
                buf.clear();
                self.read_to(file, offset, buf, direct)?
            }
            MemoryOperation::WriteFile(granule, file, offset) => {
                let direct = self.direct_align(file)?.is_some();
                let buf = self.granule(granule)?;
                self.write_from(file, offset, buf, direct)?
            }
        })
    }
}

/// Copy all of one buffer to another.
fn copy<'env, 'r>(
    from: Buffer<'r>,
    to: Buffer<'r>,
) -> Result<SyscallOp<'env, 'static, Buffers<'r>>, Error> {
    let len = u32::try_from(from.len()).map_err(|_| Error::new(ErrorKind::InvalidInput))?;
    Ok(SyscallOp::Transfer { from: Endpoint::Buffer(from), to: Endpoint::Buffer(to), len })
}
