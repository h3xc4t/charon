```compile_fail,E0277
use charon::buf::Includes;
use charon::slab::SlabSlice;

struct Custom;
impl<'a> Includes<SlabSlice<'a>, ()> for Custom {}
```
