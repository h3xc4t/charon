```
use core::num::NonZeroUsize;
use charon::direct::DirectAlign;

let align = DirectAlign::from_usize(4096, 512, 512).unwrap();
assert_eq!(align.mem_align().get(), 4096);
assert_eq!(align.offset_align().get(), 512);
assert_eq!(align.len_align().get(), 512);
```
