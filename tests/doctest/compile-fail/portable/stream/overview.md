```compile_fail,E0277
enum CustomPhase {}
impl charon::stream::StreamPhase for CustomPhase {}
```

```compile_fail,E0277
enum CustomPhase {}
impl charon::stream::ActiveStream for CustomPhase {}
```

```compile_fail,E0603
enum CustomPhase {}
impl charon::stream::sealed::Sealed for CustomPhase {}
```
