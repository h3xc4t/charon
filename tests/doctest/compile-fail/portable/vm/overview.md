```compile_fail,E0597
use charon::engine::{Config, Engine};
use charon::process::ProcessControlBlock;
use charon::slab::GranuleOrder;
use charon::vm::{Reservation, VmSlice};

let pcb = ProcessControlBlock::new();
let order = GranuleOrder::new(16).unwrap();
let _ = Engine::<VmSlice<'_>>::scope(&pcb, &Config::default(), |engine| {
    let reservation = Reservation::new(order, 4).unwrap();
    let _ = engine.register_reservation(&reservation);
}); // dropped inside the scope, while the engine may still change it
```
