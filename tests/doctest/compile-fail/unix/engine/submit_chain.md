```compile_fail,E0597
# use std::os::fd::AsFd;
# use charon::{buf::{Heap, IoBuf}, engine::Engine, op::SyscallOp};
fn link(engine: &mut Engine<'_, Heap>) {
    let (reader, _writer) = std::io::pipe().unwrap();
    let buf = IoBuf::try_heap(8).expect("heap");
    let read = SyscallOp::Read { target: reader.as_fd().into(), buf, offset: None };
    let _ = engine.submit_chain([read]);
} // `reader` dropped here while still borrowed
```
