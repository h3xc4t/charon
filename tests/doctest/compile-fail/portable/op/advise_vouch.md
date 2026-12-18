```compile_fail,E0133
let _ = charon::op::AdviseVouch::new(); // the caller's obligation is unstated
```

```compile_fail,E0603
let _ = charon::op::AdviseVouch(()); // the field is private
```

```compile_fail,E0599
fn twice(vouch: charon::op::AdviseVouch) {
    let _ = vouch.clone(); // one word, one advice
}
```
