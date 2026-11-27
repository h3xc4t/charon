```compile_fail,E0277
enum Mine {}
impl charon::state::Writable for Mine {} // `Readable` is not implemented
```
