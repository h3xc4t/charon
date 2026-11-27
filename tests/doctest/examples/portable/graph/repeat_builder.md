```
# use charon::buf::Heap;
# use charon::error::Error;
# use charon::graph::{BufferPort, NodeId, RepeatBuilder};
# use charon::resource::{Registered, Sequential};
fn template<'g, 'e>(
    b: &mut RepeatBuilder<'g, 'e, Heap>,
    item: NodeId<'g, BufferPort>,
    out: Registered<'e, Sequential>,
) -> Result<(), Error> {
    b.send_sequential(out, item, &[])?;
    Ok(())
}
```
