```compile_fail,E0133
let _ = charon::vm::Vouch::new(); // the caller's obligation is unstated
```

```compile_fail,E0603
let _ = charon::vm::Vouch(()); // the field is private
```

```compile_fail,E0599
fn twice(vouch: charon::vm::Vouch) {
    let _ = vouch.clone(); // one word, one map
}
```
