```compile_fail,E0599
use charon::crypto::{AeadAlgorithm, AeadKey};

let key = AeadKey::from_slice(AeadAlgorithm::Aes128Gcm, &[0u8; 16]).unwrap();
let _copy = key.clone();
```
