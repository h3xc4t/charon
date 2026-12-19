```compile_fail,E0599
use charon::crypto::{KdfAlgorithm, KdfKey};

let key = KdfKey::from_slice(KdfAlgorithm::HkdfSha256, b"ikm").unwrap();
let _copy = key.clone();
```
