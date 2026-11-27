```compile_fail,E0599
fn twice(ticket: charon::graph::RepeatTicket<'_>) {
    let _copy = ticket.clone();
}
```
