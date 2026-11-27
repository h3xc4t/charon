```compile_fail,E0277
enum Mine {}
impl charon::resource::Kind for Mine {
    const KIND: charon::resource::ResourceKind = charon::resource::ResourceKind::Seekable;
}
```
