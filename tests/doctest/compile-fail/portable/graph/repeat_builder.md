```compile_fail,E0599
# use charon::buf::Heap;
# use charon::graph::{BufferPort, NodeId, RepeatBuilder};
# use charon::op::SyscallOp;
# use core::time::Duration;
fn template<'g>(b: &mut RepeatBuilder<'g, '_, Heap>, _item: NodeId<'g, BufferPort>) {
    b.add(SyscallOp::Timeout { duration: Duration::ZERO }, &[]);
}
```
