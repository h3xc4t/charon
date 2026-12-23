```
use charon::buf::Heap;
use charon::engine::{Config, Engine};
use charon::offload::OffloadPlaces;
use charon::process::ProcessControlBlock;
use charon::quirks::Quirks;

static PCB: ProcessControlBlock = ProcessControlBlock::new();

let words = ["blocking", "work"];
let config = Config::default().with_quirks(Quirks::OFFLOAD_MAY_BLOCK);
let length = Engine::<Heap>::scope(&PCB, &config, |engine| {
    engine.scoped_offload(|scope| {
        let count = || words.iter().map(|word| word.len()).sum::<usize>();
        let handle = scope.spawn(OffloadPlaces::LOCAL, count).map_err(|refused| refused.error)?;
        scope.join(handle)
    })
});
assert_eq!(length.expect("engine").expect("closure"), 12);
```
