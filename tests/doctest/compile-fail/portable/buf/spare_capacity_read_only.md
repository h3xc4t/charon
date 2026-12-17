```compile_fail,E0599
use core::ptr::NonNull;
use charon::buf::{CpuAccessible, IoBuf, KernelSource, MemorySource, OpaqueSource};
use charon::state::Unsubmitted;

struct Sealed(NonNull<u8>, usize);
// SAFETY: (sketch) a read-only view of a write-sealed memfd.
unsafe impl KernelSource for Sealed {
    fn as_ptr(&self) -> NonNull<u8> { self.0 }
}
// SAFETY: (sketch) as above.
unsafe impl OpaqueSource for Sealed {
    fn capacity(&self) -> usize { self.1 }
    fn initially_initialized(&self) -> usize { self.1 }
}
// SAFETY: (sketch) as above.
unsafe impl MemorySource for Sealed {}
// SAFETY: (sketch) as above.
unsafe impl CpuAccessible for Sealed {}

fn spare(buf: &mut IoBuf<Sealed, Unsubmitted>) {
    let _ = buf.spare_capacity_mut(); // read-only memory is not `CpuWritable`
}
```
