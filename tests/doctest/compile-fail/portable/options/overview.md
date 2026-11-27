```compile_fail,E0609
let setup = charon::options::SocketSetup::default();
let _ = (&setup.unix, &setup.windows);
```

```compile_fail,E0609
let setup = charon::options::SocketSetup::default();
let _ = (&setup.linux, &setup.freebsd, &setup.apple);
```
