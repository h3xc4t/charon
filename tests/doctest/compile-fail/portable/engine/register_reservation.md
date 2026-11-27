```compile_fail,E0308
use charon::engine::Engine;
use charon::state::KernelOnly;
use charon::vm::{Reservation, VmSlice};

fn run<'r>(engine: &mut Engine<'_, VmSlice<'r>>, files: &'r Reservation<KernelOnly>) {
    engine.register_reservation(files).ok();
}
```
