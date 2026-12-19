```compile_fail,E0599
use charon::crypto::{MacAlgorithm, MacKey};

let key = MacKey::from_slice(MacAlgorithm::HmacSha256, b"secret").unwrap();
let _copy = key.clone();
```
