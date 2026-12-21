//! Bounds for Linux native ancillary records.

/// Linux's `cmsghdr` (`include/linux/socket.h`): a `size_t` length, the
/// level and the type. Kani checks it on any host, so it does not borrow
/// the host's `cmsghdr`.
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Zeroable, bytemuck::Pod, zerocopy::FromBytes)]
pub(super) struct Header {
    pub(super) len: usize,
    pub(super) level: i32,
    pub(super) kind: i32,
}

pub(super) const ALIGN: usize = align_of::<usize>();
pub(super) const HEADER: usize = size_of::<Header>();

pub(super) fn record(bytes: &[u8]) -> Option<(i32, i32, &[u8], usize)> {
    let header = crate::abi::prefix::<Header>(bytes)?;
    let data = bytes.get(HEADER..header.len)?;
    Some((header.level, header.kind, data, header.len.checked_next_multiple_of(ALIGN)?))
}

#[cfg(kani)]
#[path = "../../../../tests/kani/linux/sys/unix/rights/records.rs"]
mod proofs;
