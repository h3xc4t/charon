```compile_fail,E0277
use charon::buf::Heap;
use charon::engine::Engine;
use charon::slab::Slab;

fn try_pin(engine: &mut Engine<'_, charon::buffer_set![Heap]>, slab: &Slab) {
    let _ = engine.register_slab(slab);
}
```
