```compile_fail,E0599
use charon::crypto::{KeyExchangeAlgorithm, KeyExchangeSecret};

let key = KeyExchangeSecret::from_bytes(KeyExchangeAlgorithm::X25519, &[1_u8; 32]).unwrap();
let _copy = key.clone();
```
