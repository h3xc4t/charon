```
use charon::buf::{CpuAccessible, IoBuf};
use charon::state::UserOwned;

fn bytes<S: CpuAccessible, St: UserOwned>(buf: &IoBuf<S, St>) -> &[u8] {
    buf.as_slice()
}
```
