```compile_fail,E0277
enum Mine {}
impl charon::state::BufState for Mine {} // `Sealed` is not implemented
```

```compile_fail,E0603
enum Mine {}
impl charon::state::sealed::Sealed for Mine {} // module is private
```
