```
use charon::buf::Heap;
use charon::engine::{Config, Engine};
use charon::process::ProcessControlBlock;

static PCB: ProcessControlBlock = ProcessControlBlock::new();

let capacity = Engine::<Heap>::scope(&PCB, &Config::default(), |engine| engine.capacity())
    .expect("engine");
assert!(capacity > 0);
```
