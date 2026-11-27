```compile_fail,E0277
enum Mine {}
impl charon::state::Access for Mine {} // `Sealed` is not implemented
```
