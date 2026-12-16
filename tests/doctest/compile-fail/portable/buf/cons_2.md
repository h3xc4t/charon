```compile_fail,E0599
use core::ptr::NonNull;
use charon::buf::{Heap, IoBuf, KernelSource, OpaqueSource};
use charon::state::Completed;

struct FileWindow(NonNull<u8>, usize);
// SAFETY: (sketch) a shared file mapping this value holds.
unsafe impl KernelSource for FileWindow {
    fn as_ptr(&self) -> NonNull<u8> { self.0 }
}

// SAFETY: (sketch) as above.
unsafe impl OpaqueSource for FileWindow {
    fn capacity(&self) -> usize { self.1 }
    fn initially_initialized(&self) -> usize { self.1 }
}

type Buffers = charon::buffer_set![Heap, FileWindow];

fn peek(buf: &IoBuf<Buffers, Completed>) -> &[u8] {
    buf.as_slice() // the buffer may be a `FileWindow`
}
```
