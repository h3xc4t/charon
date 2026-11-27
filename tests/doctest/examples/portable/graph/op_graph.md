```
use core::time::Duration;

use charon::buf::Heap;
use charon::graph::OpGraph;
use charon::op::{SocketDomain, SocketType, SyscallOp};

let socket = || SyscallOp::Socket {
    domain: SocketDomain::Ipv4,
    kind: SocketType::Stream,
    setup: None,
};
// a and b run together; c starts once both have succeeded. A timeout
// goes last: one that expires ends the operations after it.
let graph = OpGraph::<Heap>::build(|g| {
    let a = g.add(socket(), &[])?;
    let b = g.add(socket(), &[])?;
    g.add(SyscallOp::Timeout { duration: Duration::from_millis(3) }, &[a, b])?;
    Ok::<_, charon::engine::Rejected<'_, '_, Heap>>(())
})
.expect("three nodes fit");
assert_eq!(graph.len(), 3);
assert_eq!(graph.shape().edges().len(), 2);
```
