```
use charon::buf::Heap;
use charon::engine::{Config, Engine};
use charon::offload::OffloadPlaces;
use charon::process::ProcessControlBlock;
use charon::quirks::Quirks;

static PCB: ProcessControlBlock = ProcessControlBlock::new();

let words = ["blocking", "work"];
let config = Config::default().with_quirks(Quirks::OFFLOAD_MAY_BLOCK);
let length = Engine::<Heap>::scope_with(&PCB, &config, |engine, _outside| {
    let count = || words.iter().map(|word| word.len()).sum::<usize>();
    let offload = engine.offload(OffloadPlaces::LOCAL, count).map_err(|refused| refused.error)?;
    let completion = engine.wait()?.expect("one operation is in flight");
    assert_eq!(completion.cookie, offload.ticket.cookie());
    completion.outcome.to_result()?;
    Ok::<_, charon::error::Error>(offload.output.take().expect("it finished"))
});
assert_eq!(length.expect("engine").expect("closure"), 12);
```
