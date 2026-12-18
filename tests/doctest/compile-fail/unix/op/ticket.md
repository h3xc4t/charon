```compile_fail,E0521
# use std::os::fd::AsFd;
# use charon::{buf::{Heap, IoBuf}, engine::{Config, Engine}, op::SyscallOp};
# use charon::process::ProcessControlBlock;
static PCB: ProcessControlBlock = ProcessControlBlock::new();
let config = Config::default();
let (reader, _writer) = std::io::pipe().unwrap();
Engine::<Heap>::scope(&PCB, &config, |outer| {
    let buf = IoBuf::try_heap(8).expect("heap");
    let read = SyscallOp::Read { target: reader.as_fd().into(), buf, offset: None };
    let ticket = outer.submit(read).unwrap();
    Engine::<Heap>::scope(&PCB, &config, |inner| {
        let _ = inner.cancel(ticket); // `ticket` is branded with `outer`
    })
    .ok();
})
.ok();
```
