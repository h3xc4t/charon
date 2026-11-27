```compile_fail,E0277
use charon::buf::{HandleSource, Heap};

fn by_descriptor<S: HandleSource>() {}
fn mixed<F: HandleSource>() {
    by_descriptor::<charon::buffer_set![Heap, F]>(); // may be a `Heap`
}
```
