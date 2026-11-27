```compile_fail
# use charon::{buf::Heap, engine::{Config, Engine}, process::ProcessControlBlock};
static PCB: ProcessControlBlock = ProcessControlBlock::new();
let id = Engine::<Heap>::scope(&PCB, &Config::default(), |engine| {
    let file = std::fs::File::open("/dev/null").unwrap();
    engine.register(file).unwrap()
});
```
