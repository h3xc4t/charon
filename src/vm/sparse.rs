//! Sparse binding and visibility. An operation owns every granule in its
//! span until a matching terminal completion.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{CpuMemory, CpuOperation, Pending};

use core::num::NonZeroU32;

use super::{Ended, granule_range};
use crate::cookie::CompletionCookie;
use crate::error::ErrorKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
enum Stable {
    Unbound,
    Uninitialized,
    Visible,
    HostDirty,
    DeviceDirty,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
enum Operation {
    Bind,
    Unbind,
    HostRead,
    HostWriteAll,
    Flush,
    DeviceRead,
    DeviceWriteAll,
    Invalidate,
}

impl Stable {
    /// State after a complete operation. A whole-granule overwrite may
    /// initialize memory. Reading requires the current initialized bytes.
    const fn after(self, op: Operation, host_visible: bool) -> Option<Self> {
        use Operation::{
            Bind, DeviceRead, DeviceWriteAll, Flush, HostRead, HostWriteAll, Invalidate, Unbind,
        };
        use Stable::{DeviceDirty, HostDirty, Unbound, Uninitialized, Visible};
        match (self, op) {
            (Unbound, Bind) => Some(Uninitialized),
            (Uninitialized | Visible, Unbind) => Some(Unbound),
            (Visible | HostDirty, HostRead) if host_visible => Some(self),
            (Uninitialized | Visible | HostDirty, HostWriteAll) if host_visible => Some(HostDirty),
            (HostDirty, Flush) | (DeviceDirty, Invalidate) | (Visible, DeviceRead) => Some(Visible),
            (Uninitialized | Visible | DeviceDirty, DeviceWriteAll) => Some(DeviceDirty),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Granule {
    Stable(Stable),
    Pending { before: Stable, after: Stable, cookie: CompletionCookie },
    Poisoned,
}

impl Granule {
    const fn admit(self, op: Operation, host_visible: bool) -> Result<(Stable, Stable), ErrorKind> {
        match self {
            Self::Stable(before) => match before.after(op, host_visible) {
                Some(after) => Ok((before, after)),
                None => Err(ErrorKind::InvalidInput),
            },
            Self::Pending { .. } => Err(ErrorKind::Busy),
            Self::Poisoned => Err(ErrorKind::InvalidInput),
        }
    }

    fn finish(self, cookie: CompletionCookie, ended: Ended) -> Result<Self, ErrorKind> {
        let Self::Pending { before, after, cookie: owner } = self else {
            return Err(ErrorKind::BadDescriptor);
        };
        if owner != cookie {
            return Err(ErrorKind::BadDescriptor);
        }
        Ok(match ended {
            Ended::Done => Self::Stable(after),
            Ended::Undone => Self::Stable(before),
            Ended::Unknown => Self::Poisoned,
        })
    }
}

#[derive(Debug)]
struct Transaction {
    first: u32,
    count: NonZeroU32,
    cookie: CompletionCookie,
}

impl Transaction {
    fn begin(
        table: &mut [Granule],
        first: u32,
        count: NonZeroU32,
        op: Operation,
        host_visible: bool,
        cookie: CompletionCookie,
    ) -> Result<Self, ErrorKind> {
        let span = granule_range(first, count).ok_or(ErrorKind::InvalidInput)?;
        let granules = table.get_mut(span).ok_or(ErrorKind::InvalidInput)?;
        // Validate the entire range before modifying the host table.
        for granule in granules.iter() {
            granule.admit(op, host_visible)?;
        }
        for granule in granules {
            let (before, after) = granule.admit(op, host_visible)?;
            *granule = Granule::Pending { before, after, cookie };
        }
        Ok(Self { first, count, cookie })
    }

    fn finish(
        &self,
        table: &mut [Granule],
        event: CompletionCookie,
        ended: Ended,
    ) -> Result<(), ErrorKind> {
        if event != self.cookie {
            return Err(ErrorKind::BadDescriptor);
        }
        let span = granule_range(self.first, self.count).ok_or(ErrorKind::BadDescriptor)?;
        let granules = table.get_mut(span).ok_or(ErrorKind::BadDescriptor)?;
        for granule in granules.iter() {
            granule.finish(event, ended)?;
        }
        for granule in granules {
            *granule = granule.finish(event, ended)?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/unit/portable/vm/sparse.rs"]
mod tests;

#[cfg(kani)]
#[path = "../../tests/kani/portable/vm/sparse.rs"]
mod proofs;
