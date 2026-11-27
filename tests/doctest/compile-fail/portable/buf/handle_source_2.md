```compile_fail,E0277
use charon::buf::HandleSource;

fn run<F: HandleSource>(engine: &charon::engine::Engine<'_, F>) {}
```
