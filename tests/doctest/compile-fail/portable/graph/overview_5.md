```compile_fail,E0521
use core::time::Duration;

use charon::{buf::Heap, engine::Rejected, graph::OpGraph, op::SyscallOp};

let wait = || SyscallOp::Timeout { duration: Duration::from_millis(1) };
let _ = OpGraph::<Heap>::build(|g1| {
    let first = g1.add(wait(), &[])?;
    let _ = OpGraph::<Heap>::build(|g2| {
        g2.add(wait(), &[first])?;
        Ok::<_, Rejected<'_, '_, Heap>>(())
    });
    Ok::<_, Rejected<'_, '_, Heap>>(())
});
```
