//! Reads and writes.
//!
//! A file that was opened for direct I/O gets the direct operations. The alignment of memory is
//! the host's business; that of offsets and lengths is the caller's.

use charon::buf::{Heap, IoBuf, IoBufs, KernelSource};
use charon::direct::DirectAlign;
use charon::error::{Error, ErrorKind};
use charon::op::{Endpoint, MAX_IOV, SyscallOp};
use charon::resource::Resource;
use charon::state::Unsubmitted;

use super::memory::{self, Buffers};
use super::{FileId, Operation, Owner};
use crate::fallible;

/// Windows takes only whole pages for vectored direct I/O, whatever the file needs. Pages suit most
/// other direct writes too, so that they need no second copy.
pub(super) const PAGE: usize = 4096;
/// The most pages of one vectored direct operation on Windows.
pub(super) const WINDOWS_PAGES: usize = 128;
/// The smallest length that a direct write can have.
const SECTOR: usize = 512;

type Buffer = IoBuf<Heap, Unsubmitted>;

/// `data` in memory of the host, to write.
///
/// # Errors
///
/// `OutOfMemory`.
pub fn copy(data: &[u8]) -> Result<Buffer, Error> {
    let direct = !data.is_empty() && data.len().is_multiple_of(SECTOR);
    aligned_copy(data, if direct { PAGE } else { 1 })
}

fn aligned_copy(data: &[u8], align: usize) -> Result<Buffer, Error> {
    let mut copy = IoBuf::try_heap_aligned(data.len(), align)?;
    copy.fill_from(data);
    Ok(copy)
}

fn memory_align(align: DirectAlign) -> usize {
    align.mem_align().get().max(PAGE)
}

/// `data`, copied once more if a direct write cannot use its address.
fn realigned(data: Buffer, align: DirectAlign) -> Result<Buffer, Error> {
    let align = memory_align(align);
    let fits = data.as_slice().as_ptr().addr().is_multiple_of(align);
    if fits { Ok(data) } else { aligned_copy(data.as_slice(), align) }
}

/// Direct I/O has no use for the file's own position.
fn direct_offset(offset: Option<u64>) -> Result<u64, Error> {
    offset.ok_or(Error::new(ErrorKind::InvalidInput))
}

/// The most parts of one vectored operation.
pub const MAX_PARTS: usize = MAX_IOV;

/// The list of `bufs`, or the first error.
fn gather<S: KernelSource>(
    bufs: impl IntoIterator<Item = Result<IoBuf<S, Unsubmitted>, Error>>,
) -> Result<IoBufs<S, Unsubmitted>, Error> {
    let mut list = IoBufs::new();
    for buf in bufs {
        list.push(buf?).map_err(|(error, _buf)| error)?;
    }
    Ok(list)
}

const fn check_count(parts: usize) -> Result<(), Error> {
    if parts > MAX_PARTS { Err(Error::new(ErrorKind::InvalidInput)) } else { Ok(()) }
}

/// The operation as a [`Operation::ReadVectored`] for these lengths.
///
/// # Errors
///
/// `OutOfMemory`, and `InvalidInput` for more than [`MAX_PARTS`].
pub fn read_vectored(
    file: FileId,
    offset: Option<u64>,
    lens: &[usize],
) -> Result<Operation, Error> {
    check_count(lens.len())?;
    let mut parts = fallible::list(lens.len())?;
    parts.extend_from_slice(lens);
    Ok(Operation::ReadVectored { file, offset, lens: parts })
}

/// The operation as a [`Operation::WriteVectored`] with a copy of these parts.
///
/// # Errors
///
/// `OutOfMemory`, and `InvalidInput` for more than [`MAX_PARTS`].
pub fn write_vectored<'a>(
    file: FileId,
    offset: Option<u64>,
    parts: impl ExactSizeIterator<Item = &'a [u8]>,
) -> Result<Operation, Error> {
    check_count(parts.len())?;
    let mut data = fallible::list(parts.len())?;
    for part in parts {
        data.push(copy(part)?);
    }
    Ok(Operation::WriteVectored { file, offset, data })
}

impl<'env, 'r> Owner<'_, 'env, 'r> {
    pub(super) fn read(
        &mut self,
        file: FileId,
        offset: Option<u64>,
        len: usize,
    ) -> Result<SyscallOp<'env, 'static, Buffers<'r>>, Error> {
        let align = self.direct_align(file)?;
        let buf = IoBuf::<Heap, _>::try_heap_aligned(len, align.map_or(1, memory_align))?;
        self.read_to(file, offset, buf.widen(), align.is_some())
    }

    /// Read into a buffer, whose address suits direct I/O.
    pub(super) fn read_to(
        &mut self,
        file: FileId,
        offset: Option<u64>,
        buf: memory::Buffer<'r>,
        direct: bool,
    ) -> Result<SyscallOp<'env, 'static, Buffers<'r>>, Error> {
        let target = self.target(file)?;
        Ok(if direct {
            SyscallOp::ReadDirect { target, buf, offset: direct_offset(offset)? }
        } else {
            SyscallOp::Read { target, buf, offset }
        })
    }

    pub(super) fn write(
        &mut self,
        file: FileId,
        offset: Option<u64>,
        data: Buffer,
    ) -> Result<SyscallOp<'env, 'static, Buffers<'r>>, Error> {
        let align = self.direct_align(file)?;
        let buf = match align {
            Some(align) => realigned(data, align)?,
            None => data,
        };
        self.write_from(file, offset, buf.widen(), align.is_some())
    }

    /// Write a buffer, whose address suits direct I/O.
    pub(super) fn write_from(
        &mut self,
        file: FileId,
        offset: Option<u64>,
        buf: memory::Buffer<'r>,
        direct: bool,
    ) -> Result<SyscallOp<'env, 'static, Buffers<'r>>, Error> {
        let target = self.target(file)?;
        Ok(if direct {
            SyscallOp::WriteDirect { target, buf, offset: direct_offset(offset)? }
        } else {
            SyscallOp::Write { target, buf, offset }
        })
    }

    pub(super) fn read_vectored(
        &mut self,
        file: FileId,
        offset: Option<u64>,
        lens: &[usize],
    ) -> Result<SyscallOp<'env, 'static, Buffers<'r>>, Error> {
        check_count(lens.len())?;
        let target = self.target(file)?;
        let align = self.direct_align(file)?;
        let memory = align.map_or(1, memory_align);
        let bufs = lens
            .iter()
            .map(|&len| IoBuf::<Heap, _>::try_heap_aligned(len, memory).map(IoBuf::widen));
        let bufs = gather(bufs)?;
        Ok(match align {
            None => SyscallOp::Readv { target, bufs, offset },
            Some(_) => SyscallOp::ReadvDirect { target, bufs, offset: direct_offset(offset)? },
        })
    }

    pub(super) fn write_vectored(
        &mut self,
        file: FileId,
        offset: Option<u64>,
        data: Vec<Buffer>,
    ) -> Result<SyscallOp<'env, 'static, Buffers<'r>>, Error> {
        check_count(data.len())?;
        let target = self.target(file)?;
        Ok(match self.direct_align(file)? {
            None => SyscallOp::Writev {
                target,
                bufs: IoBufs::try_from_iter(data.into_iter().map(IoBuf::widen))?,
                offset,
            },
            Some(align) => {
                let bufs = data.into_iter().map(|data| realigned(data, align).map(IoBuf::widen));
                let bufs = gather(bufs)?;
                SyscallOp::WritevDirect { target, bufs, offset: direct_offset(offset)? }
            }
        })
    }

    /// One end of a transfer.
    pub(super) fn endpoint(
        &mut self,
        file: FileId,
        offset: Option<u64>,
    ) -> Result<Endpoint<'env, Buffers<'r>>, Error> {
        match (self.file(file)?, offset) {
            (Resource::Seekable(file), Some(offset)) => Ok(Endpoint::Seekable { file, offset }),
            (Resource::Sequential(stream), None) => Ok(Endpoint::Sequential(stream)),
            (
                Resource::Seekable(_)
                | Resource::Sequential(_)
                | Resource::Datagram(_)
                | Resource::Listener(_)
                | Resource::Directory(_),
                _,
            ) => Err(Error::new(ErrorKind::InvalidInput)),
        }
    }

    pub(super) fn direct_align(&mut self, file: FileId) -> Result<Option<DirectAlign>, Error> {
        let id = self.file(file)?;
        self.engine.direct_align(id.id())
    }
}
