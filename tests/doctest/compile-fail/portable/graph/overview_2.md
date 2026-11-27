```compile_fail,E0521
use charon::graph::{Shape, Ownership};

let mut escaped = None;
let _ = Shape::build(|b| {
    escaped = Some(b.read_seekable(Ownership::Intermediate, &[])?);
    Ok(())
});
```
