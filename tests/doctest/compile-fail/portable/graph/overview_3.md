```compile_fail
use charon::graph::{Shape, Ownership};

let _ = Shape::build_with(|b| b.read_seekable(Ownership::Intermediate, &[]));
```
