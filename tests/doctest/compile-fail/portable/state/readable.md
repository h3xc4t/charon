```compile_fail,E0277
enum Mine {}
impl charon::state::Readable for Mine {} // `Access` is not implemented
```
