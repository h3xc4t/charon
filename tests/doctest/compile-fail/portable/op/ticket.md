```compile_fail,E0382
# use charon::{buf::Heap, engine::Engine, op::Ticket, state::Running};
fn twice<'e>(engine: &mut Engine<'e, Heap>, ticket: Ticket<'e, Running>) {
    let _ = engine.cancel(ticket);
    let _ = engine.cancel(ticket); // use of moved value
}
```
