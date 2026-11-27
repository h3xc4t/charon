```compile_fail,E0308
use charon::{op::{FileOffset, IoPosition}, resource::{Registered, Sequential}};

fn position(stream: Registered<'_, Sequential>, offset: FileOffset) -> IoPosition<'_> {
    IoPosition::At { file: stream, offset }
}
```
