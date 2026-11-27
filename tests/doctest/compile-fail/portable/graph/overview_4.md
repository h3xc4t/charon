```compile_fail,E0308
use charon::graph::{Shape, Ownership};

let _ = Shape::build(|b| {
    let buf = b.read_seekable(Ownership::Intermediate, &[])?;
    let _ = b.read_from_seekable(buf, Ownership::Intermediate, &[])?;
    Ok(())
});
```

```compile_fail,E0308
use charon::graph::{Shape, Ownership};

let _ = Shape::build(|b| {
    let file = b.seekable_source(&[])?;
    let _ = b.send_sequential(file, Ownership::Intermediate, &[])?;
    Ok(())
});
```
