```compile_fail
use charon::buf::Heap;
use charon::engine::{Config, Engine};
use charon::graph::RepeatTicket;
use charon::process::ProcessControlBlock;
static PCB: ProcessControlBlock = ProcessControlBlock::new();
fn mix(ticket: RepeatTicket<'_>) {
    Engine::<Heap>::scope(&PCB, &Config::default(), |inner| {
        inner.cancel_repeat(ticket);
    })
    .ok();
}
```
