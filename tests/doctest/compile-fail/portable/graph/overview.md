```compile_fail,E0521
use charon::graph::{Shape, Ownership};

let _ = Shape::build(|b1| {
    let read = b1.read_seekable(Ownership::Intermediate, &[])?;
    let _ = Shape::build(|b2| {
        let _ = b2.send_sequential(read, Ownership::Intermediate, &[])?;
        Ok(())
    });
    Ok(())
});
```
