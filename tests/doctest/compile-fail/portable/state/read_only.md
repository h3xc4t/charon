```compile_fail,E0599
use charon::buf::IoBuf;
use charon::state::{ReadOnly, Unsubmitted};
use charon::vm::VmSlice;

fn fill(buf: &mut IoBuf<VmSlice<'_, ReadOnly>, Unsubmitted>) {
    buf.as_mut_slice(); // the pages are mapped read-only
}
```
