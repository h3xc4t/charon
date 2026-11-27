```
# #[cfg(unix)]
# fn main() -> Result<(), Box<dyn std::error::Error>> {
use std::os::fd::AsFd;

use charon::buf::{Heap, IoBuf};
use charon::engine::{Config, Engine};
use charon::op::{Done, SyscallOp, TerminalOutcome};
use charon::process::ProcessControlBlock;

// The process's state; every engine of the process gets the same one.
let pcb = ProcessControlBlock::new();
let (reader, writer) = std::io::pipe()?;
Engine::<Heap>::scope(&pcb, &Config::default(), |engine| {
    let mut buf = IoBuf::new(Heap::new(16));
    buf.fill_from(b"obol");
    let op = SyscallOp::Write { target: writer.as_fd().into(), buf, offset: None };
    let ticket = engine.submit(op).map_err(|rejected| rejected.error)?;

    let completion = engine.wait()?.expect("one operation is in flight");
    assert_eq!(completion.cookie, ticket.cookie());
    assert_eq!(completion.outcome, TerminalOutcome::Completed(4));

    // The buffer comes back, ready to be reused.
    let Done::Write(buf) = completion.done else { unreachable!() };
    let op = SyscallOp::Read { target: reader.as_fd().into(), buf: buf.reset(), offset: None };
    let _ticket = engine.submit(op).map_err(|rejected| rejected.error)?;
    let Done::Read(buf) = engine.wait()?.expect("in flight").done else { unreachable!() };
    assert_eq!(buf.as_slice(), b"obol");
    Ok::<_, charon::error::Error>(())
})??;
# Ok(())
# }
# #[cfg(not(unix))]
# fn main() {}
```
