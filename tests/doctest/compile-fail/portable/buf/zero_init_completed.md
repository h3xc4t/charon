```compile_fail,E0599
use charon::buf::{Heap, IoBuf};
use charon::state::Completed;

fn wipe(buf: &mut IoBuf<Heap, Completed>) {
    buf.zero_init(); // `reset` it first
}
```
