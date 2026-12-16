```
use charon::buf::{Heap, IoBuf, OpaqueSource};

/// Device memory with no mapping in this process.
struct Vram(usize);
// SAFETY: (sketch) the value holds the device allocation.
unsafe impl OpaqueSource for Vram {
    fn capacity(&self) -> usize { self.0 }
    fn initially_initialized(&self) -> usize { self.0 }
}

let mut buf = IoBuf::new(Vram(4096));
buf.set_len(512);
let buf = buf.widen::<charon::buffer_set![Heap, Vram], _>();
let Ok(buf) = buf.narrow::<Vram, _>() else { unreachable!() };
assert_eq!((buf.len(), buf.capacity()), (512, 4096));
```
