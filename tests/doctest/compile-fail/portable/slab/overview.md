```compile_fail,E0597
use charon::engine::{Config, Engine};
use charon::process::ProcessControlBlock;
use charon::slab::{GranuleOrder, PageSize, Slab, SlabSlice};

let pcb = ProcessControlBlock::new();
let order = GranuleOrder::new(12).unwrap();
let _ = Engine::<SlabSlice<'_>>::scope(&pcb, &Config::default(), |engine| {
    let slab = Slab::new(order, 4, PageSize::Base).unwrap();
    let _ = engine.register_slab(&slab);
}); // `slab` dropped inside the scope, while the engine may still use it
```
