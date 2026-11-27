```compile_fail,E0277
enum CustomPort {}
impl charon::graph::PortKind for CustomPort {}
```

```compile_fail,E0603
enum CustomPort {}
impl charon::graph::sealed::Sealed for CustomPort {}
```
