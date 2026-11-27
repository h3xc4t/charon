```compile_fail
use charon::stream::StreamBuf;

fn rebrand<'b, 'e1, 'e2>(buf: StreamBuf<'b, 'e1>) -> StreamBuf<'b, 'e2> {
    buf
}
```
