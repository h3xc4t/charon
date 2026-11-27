```compile_fail,E0277
# use charon::buf::{Heap, KernelSource};
struct Mine(Heap);
impl charon::parcel::Portable for Mine {}
```
