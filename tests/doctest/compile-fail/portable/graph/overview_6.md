```compile_fail,E0521
use charon::{buf::Heap, error::Error, graph::OpGraph, resource::{Registered, Seekable}};

fn cross<'e>(file: Registered<'e, Seekable>) {
    let _ = OpGraph::<Heap>::build(|g1| {
        let buf = g1.read_seekable(file, 0, 16, &[])?;
        let _ = OpGraph::<Heap>::build(|g2| {
            let _ = g2.write_seekable(file, 0, buf, &[])?;
            Ok::<_, Error>(())
        });
        Ok::<_, Error>(())
    });
}
```

```compile_fail
use charon::{buf::Heap, graph::OpGraph, resource::{Registered, Seekable}};

fn escape<'e>(file: Registered<'e, Seekable>) {
    let _ = OpGraph::<Heap>::build_with(|g| g.read_seekable(file, 0, 16, &[]));
}
```
