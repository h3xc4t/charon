```compile_fail,E0599
use charon::buf::{Heap, IoBuf};
use charon::state::{InFlight, Running};

fn take(buf: IoBuf<charon::buffer_set![Heap], InFlight<Running>>) {
    let _ = buf.narrow::<Heap, _>();
}
```
