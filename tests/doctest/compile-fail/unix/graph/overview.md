```compile_fail,E0597
# use std::os::fd::AsFd;
use charon::{buf::{Heap, IoBuf}, engine::Rejected, graph::OpGraph, op::SyscallOp};

let (reader, _writer) = std::io::pipe().unwrap();
let _ = OpGraph::<Heap>::build(|g| {
    let buf = IoBuf::try_heap(8).expect("heap");
    g.add(SyscallOp::Read { target: reader.as_fd().into(), buf, offset: None }, &[])?;
    Ok::<_, Rejected<'_, '_, Heap>>(())
});
```
