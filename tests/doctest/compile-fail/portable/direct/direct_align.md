```compile_fail,E0451
use core::num::NonZeroUsize;
use charon::direct::DirectAlign;

let three = NonZeroUsize::new(3).unwrap();
let _bad = DirectAlign {
    mem_align: three,
    offset_align: three,
    len_align: three,
    max_io_bytes: None,
};
```
