```compile_fail,E0521
# use charon::{buf::Heap, engine::{Config, Engine}, process::ProcessControlBlock};
static PCB: ProcessControlBlock = ProcessControlBlock::new();
let config = Config::default();
Engine::<Heap>::scope(&PCB, &config, |outer| {
    let file = std::fs::File::open("/dev/null").unwrap();
    let id = outer.register(file).unwrap();
    Engine::<Heap>::scope(&PCB, &config, |inner| {
        inner.unregister(id).ok(); // `id` is branded with `outer`
    })
    .ok();
})
.ok();
```
