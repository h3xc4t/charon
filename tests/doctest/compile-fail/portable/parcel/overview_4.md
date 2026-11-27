```compile_fail,E0521
# use charon::{buf::Heap, engine::{Config, Engine}, process::ProcessControlBlock};
# use charon::resource::Seekable;
static PCB: ProcessControlBlock = ProcessControlBlock::new();
let config = Config::default();
Engine::<Heap>::scope(&PCB, &config, |outer| {
    let file = std::fs::File::open("/dev/null").unwrap();
    let id = outer.register_as::<Seekable>(file).unwrap();
    Engine::<Heap>::scope(&PCB, &config, |inner| {
        inner.detach(&PCB, id).ok(); // `id` is branded with `outer`
    })
    .ok();
})
.ok();
```
