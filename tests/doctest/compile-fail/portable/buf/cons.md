```compile_fail,E0283
use charon::buf::{Heap, IoBuf};

type Twice = charon::buffer_set![Heap, Heap];

let buf = IoBuf::new(Heap::new(8)).widen::<Twice, _>();
```
