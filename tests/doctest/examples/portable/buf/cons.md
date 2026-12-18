```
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

type Buffers = charon::buffer_set![Heap, Pooled];

let mut buf = IoBuf::try_heap(8).expect("heap");
buf.fill_from(b"obol");
let buf = buf.widen::<Buffers, _>();
assert_eq!(buf.as_slice(), b"obol"); // every member is `CpuAccessible`
let Err(buf) = buf.narrow::<Pooled, _>() else { unreachable!() };
let Ok(buf) = buf.narrow::<Heap, _>() else { unreachable!() };
assert_eq!(buf.len(), 4);
```
