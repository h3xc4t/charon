```compile_fail,E0599
use charon::buf::{Heap, IoBuf};
use charon::state::{InFlight, Running};

fn peek(buf: &IoBuf<Heap, InFlight<Running>>) -> &[u8] {
    buf.initialized_slice() // no accessor while the kernel owns the memory
}
```
