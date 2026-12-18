```compile_fail,E0277
use core::ptr::NonNull;
use charon::buf::{
    CpuAccessible, CpuWritable, Heap, IoBuf, KernelSource, MemorySource, OpaqueSource,
};

/// Heap memory a pool hands out.
struct Pooled(Heap);
// SAFETY: every answer is the owned `Heap`'s.
unsafe impl KernelSource for Pooled {
    fn as_ptr(&self) -> NonNull<u8> { self.0.as_ptr() }
}

// SAFETY: (sketch) as above.
unsafe impl OpaqueSource for Pooled {
    fn capacity(&self) -> usize { self.0.capacity() }
    fn initially_initialized(&self) -> usize { self.0.initially_initialized() }
}
// SAFETY: as above.
unsafe impl MemorySource for Pooled {}
// SAFETY: as above.
unsafe impl CpuAccessible for Pooled {}
// SAFETY: as above.
unsafe impl CpuWritable for Pooled {}

type Buffers = charon::buffer_set![Pooled];

let buf = IoBuf::try_heap(8).expect("heap").widen::<Buffers, _>(); // not a member
```
