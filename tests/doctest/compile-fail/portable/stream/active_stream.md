```compile_fail,E0277
use charon::stream::{ActiveStream, StreamCanceling};

fn requires_active<P: ActiveStream>() {}
requires_active::<StreamCanceling>();
```
