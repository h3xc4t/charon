```compile_fail,E0277
use charon::buf::{Heap, Includes};
use charon::slab::SlabSlice;

fn requires_slab<'a, S: Includes<SlabSlice<'a>, I>, I>() {}
requires_slab::<Heap, _>(); // `Heap` does not include `SlabSlice`
```
