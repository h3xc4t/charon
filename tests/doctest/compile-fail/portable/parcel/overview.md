```compile_fail,E0277
# use charon::{engine::Engine, op::SyscallOp, slab::SlabSlice};
fn send<'s>(engine: &Engine<'_, SlabSlice<'s>>, op: SyscallOp<'_, 'static, SlabSlice<'s>>) {
    engine.detach_op(op).ok();
}
```
