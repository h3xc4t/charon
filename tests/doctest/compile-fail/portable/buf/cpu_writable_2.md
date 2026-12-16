```compile_fail,E0599
use core::ptr::NonNull;
use charon::buf::{CpuAccessible, Heap, IoBuf, KernelSource, MemorySource, OpaqueSource};
use charon::state::Completed;

struct Sealed(NonNull<u8>, usize);
// SAFETY: (sketch) a read-only view of a write-sealed memfd.
unsafe impl KernelSource for Sealed {
    fn as_ptr(&self) -> NonNull<u8> { self.0 }
}
// SAFETY: (sketch) as above.
unsafe impl OpaqueSource for Sealed {
    fn capacity(&self) -> usize { self.1 }
    fn initially_initialized(&self) -> usize { 0 }
}
// SAFETY: (sketch) as above.
unsafe impl MemorySource for Sealed {}
// SAFETY: (sketch) as above.
unsafe impl CpuAccessible for Sealed {}

fn scribble(buf: &mut IoBuf<charon::buffer_set![Heap, Sealed], Completed>) {
    let _ = buf.as_slice(); // fine: every member may be read
    buf.as_mut_slice().fill(0); // the buffer may be `Sealed`
}
```
