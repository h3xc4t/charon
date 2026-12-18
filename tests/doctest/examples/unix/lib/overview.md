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
let path = std::env::temp_dir().join(format!("charon-example-{}", std::process::id()));
let file = std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(&path)?;
std::fs::remove_file(path)?;
Engine::<Heap>::scope(&pcb, &Config::default(), |engine| {
    let mut buf = IoBuf::try_heap(16).expect("heap");
    buf.fill_from(b"obol");
    let op = SyscallOp::Write { target: file.as_fd().into(), buf, offset: Some(0) };
    let ticket = engine.submit(op).map_err(|rejected| rejected.error)?;

    let completion = engine.wait()?.expect("one operation is in flight");
    assert_eq!(completion.cookie, ticket.cookie());
    assert_eq!(completion.outcome, TerminalOutcome::Completed(4));

    // The buffer comes back, ready to be reused.
    let Done::Write(buf) = completion.done else { unreachable!() };
    let op = SyscallOp::Read { target: file.as_fd().into(), buf: buf.reset(), offset: Some(0) };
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
