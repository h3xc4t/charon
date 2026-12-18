```compile_fail,E0283
use charon::buf::{Heap, IoBuf};

type Twice = charon::buffer_set![Heap, Heap];

let buf = IoBuf::try_heap(8).expect("heap").widen::<Twice, _>();
```
