```compile_fail,E0277
use charon::op::DirectoryDescriptor;
use charon::resource::{Registered, Seekable};

fn start<'e>(file: Registered<'e, Seekable>) -> DirectoryDescriptor<'e, 'static> {
    file.into()
}
```
