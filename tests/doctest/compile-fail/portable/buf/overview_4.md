```compile_fail,E0599
use core::ptr::NonNull;
use charon::buf::{IoBuf, KernelSource, MemorySource, OpaqueSource};
use charon::state::Completed;

struct Device(NonNull<u8>, usize);
// SAFETY: (sketch) a mapped, initialised, uncached device window.
unsafe impl KernelSource for Device {
    fn as_ptr(&self) -> NonNull<u8> { self.0 }
}

// SAFETY: (sketch) as above.
unsafe impl OpaqueSource for Device {
    fn capacity(&self) -> usize { self.1 }
    fn initially_initialized(&self) -> usize { 0 }
}
// SAFETY: (sketch) as above.
unsafe impl MemorySource for Device {}

fn peek(buf: &IoBuf<Device, Completed>) -> &[u8] {
    buf.as_slice() // `Device` is not `CpuAccessible`
}
```
