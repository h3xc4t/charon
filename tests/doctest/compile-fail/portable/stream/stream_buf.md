```compile_fail,E0597
use charon::stream::StreamBuf;

fn borrow<'b, 'e>(_guard: &'b str) -> StreamBuf<'b, 'e> {
    loop {}
}

let mut escaped: Option<StreamBuf<'_, '_>> = None;
{
    let local = String::from("pool");
    escaped = Some(borrow(&local));
}
drop(escaped);
```
