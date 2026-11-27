```compile_fail,E0599
use charon::buf::{Heap, IoBuf};
use charon::state::Completed;

fn refill(buf: &mut IoBuf<Heap, Completed>) {
    buf.fill_from(b"again"); // `reset` it first
}
```
