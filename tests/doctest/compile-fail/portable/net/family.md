```compile_fail,E0277
use charon::buf::Heap;
use charon::net::family::{Family, Has, Stream};
use charon::op::SyscallOp;

fn frames<F: Family>(family: F) {
    drop(SyscallOp::<Heap>::socket(family, Stream, None));
}
```
