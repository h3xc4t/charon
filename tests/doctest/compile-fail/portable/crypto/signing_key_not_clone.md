```compile_fail,E0599
use charon::crypto::SigningKey;

let key = SigningKey::ed25519_from_seed(&[1_u8; 32]);
let _copy = key.clone();
```
