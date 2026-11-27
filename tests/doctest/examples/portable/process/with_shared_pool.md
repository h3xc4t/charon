```
use core::num::NonZeroUsize;
use charon::buf::Heap;
use charon::engine::{Config, Engine};
use charon::process::ProcessControlBlock;

const FOUR: NonZeroUsize = NonZeroUsize::new(4).unwrap();
const JOBS: NonZeroUsize = NonZeroUsize::new(256).unwrap();
static PCB: ProcessControlBlock = ProcessControlBlock::new().with_shared_pool(FOUR, JOBS);

let one = Engine::<Heap>::scope(&PCB, &Config::default(), |engine| engine.capacity());
let two = Engine::<Heap>::scope(&PCB, &Config::default(), |engine| engine.capacity());
assert_eq!(one.expect("engine"), two.expect("engine"));
```
