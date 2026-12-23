```compile_fail,E0597
use charon::buf::Heap;
use charon::engine::Engine;
use charon::offload::OffloadPlaces;

fn dangling(engine: &mut Engine<'_, Heap>) {
    engine.scoped_offload(|scope| {
        let local = 1;
        let borrow = &local;
        drop(scope.spawn(OffloadPlaces::LOCAL, move || *borrow));
    });
}
```
