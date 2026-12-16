```compile_fail,E0599
use charon::buf::{IoBuf, OpaqueSource};

struct Vram(usize);
// SAFETY: (sketch) the value holds the device allocation.
unsafe impl OpaqueSource for Vram {
    fn capacity(&self) -> usize { self.0 }
    fn initially_initialized(&self) -> usize { self.0 }
}

fn peek(buf: &IoBuf<Vram, charon::state::Completed>) -> &[u8] {
    buf.as_slice() // there is no address to load from
}
```
