```compile_fail
use charon::buf::Heap;
use charon::engine::Engine;
use charon::offload::OffloadPlaces;

fn escaping(engine: &mut Engine<'_, Heap>) {
    let _handle = engine.scoped_offload(|scope| scope.spawn(OffloadPlaces::LOCAL, || 1).ok());
}
```
