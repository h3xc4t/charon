```compile_fail,E0277
use charon::stream::{StreamRunning, StreamTicket};

fn assert_clone<T: Clone>() {}
assert_clone::<StreamTicket<'_, StreamRunning>>();
```

```compile_fail,E0277
use charon::stream::{StreamRunning, StreamTicket};

fn assert_copy<T: Copy>() {}
assert_copy::<StreamTicket<'_, StreamRunning>>();
```
