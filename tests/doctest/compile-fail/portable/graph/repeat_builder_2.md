```compile_fail,E0599
# use charon::buf::Heap;
# use charon::graph::{BufferPort, NodeId, RepeatBuilder};
# use charon::resource::{Registered, Seekable};
fn template<'g, 'e>(
    b: &mut RepeatBuilder<'g, 'e, Heap>,
    item: NodeId<'g, BufferPort>,
    out: Registered<'e, Seekable>,
) {
    b.write_seekable(out, 0, item, &[]);
}
```
