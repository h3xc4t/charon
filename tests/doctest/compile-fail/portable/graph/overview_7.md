```compile_fail,E0308
use core::time::Duration;
use charon::{
    buf::Heap,
    error::Error,
    graph::OpGraph,
    op::SyscallOp,
    resource::{Registered, Seekable},
};

fn wrong_port<'e>(file: Registered<'e, Seekable>) {
    let _ = OpGraph::<Heap>::build(|g| {
        let dep = g.add(SyscallOp::Timeout { duration: Duration::ZERO }, &[])
            .map_err(|r| r.error)?;
        let _ = g.write_seekable(file, 0, dep, &[])?;
        Ok::<_, Error>(())
    });
}
```

```compile_fail,E0308
use charon::{buf::Heap, error::Error, graph::OpGraph, resource::{Registered, Sequential}};

fn wrong_resource<'e>(stream: Registered<'e, Sequential>) {
    let _ = OpGraph::<Heap>::build(|g| {
        let _ = g.read_seekable(stream, 0, 16, &[])?;
        Ok::<_, Error>(())
    });
}
```

```compile_fail,E0308
use charon::{buf::Heap, error::Error, graph::OpGraph, resource::{Registered, Seekable}};

fn wrong_sink_resource<'e>(file: Registered<'e, Seekable>) {
    let _ = OpGraph::<Heap>::build(|g| {
        let buf = g.read_seekable(file, 0, 16, &[])?;
        let _ = g.send_sequential(file, buf, &[])?;
        Ok::<_, Error>(())
    });
}
```
