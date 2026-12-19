```compile_fail,E0599
use charon::crypto::{HpkePrivateKey, HpkeSuite};

let (sk, _) = HpkePrivateKey::generate(HpkeSuite::X25519HkdfSha256Aes128Gcm).unwrap();
let _copy = sk.clone();
```
