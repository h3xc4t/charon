```compile_fail
use charon::stream::{StreamRunning, StreamTicket};

fn rebrand<'a, 'b>(ticket: StreamTicket<'a, StreamRunning>) -> StreamTicket<'b, StreamRunning> {
    ticket
}
```
