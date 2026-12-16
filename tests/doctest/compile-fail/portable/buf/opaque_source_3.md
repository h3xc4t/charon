```compile_fail,E0277
use charon::buf::{Heap, OpaqueSource};

struct Vram(usize);
// SAFETY: (sketch) the value holds the device allocation.
unsafe impl OpaqueSource for Vram {
    fn capacity(&self) -> usize { self.0 }
    fn initially_initialized(&self) -> usize { self.0 }
}

fn run(engine: &charon::engine::Engine<'_, charon::buffer_set![Heap, Vram]>) {}
```
