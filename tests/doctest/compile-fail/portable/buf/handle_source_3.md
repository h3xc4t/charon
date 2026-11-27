```compile_fail,E0277
use charon::buf::{HandleSource, Heap};

fn by_descriptor<S: HandleSource>(_: &S) {}
by_descriptor(&Heap::new(8));
```
