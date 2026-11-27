```compile_fail,E0308
use charon::{buf::Heap, op::Endpoint, resource::{Registered, Sequential}};

fn at<'e>(stream: Registered<'e, Sequential>) -> Endpoint<'e, Heap> {
    Endpoint::Seekable { file: stream, offset: 0 }
}
```
