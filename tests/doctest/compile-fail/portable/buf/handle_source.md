```compile_fail,E0599
use charon::buf::{HandleSource, IoBuf};

fn peek<F: HandleSource>(buf: &IoBuf<F, charon::state::Completed>) -> &[u8] {
    buf.as_slice() // the bytes are in the file, not at an address
}
```
