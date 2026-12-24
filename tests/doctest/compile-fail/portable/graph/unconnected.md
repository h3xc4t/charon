```compile_fail,E0308
use charon::buf::{Heap, IoBuf};
use charon::graph::OpGraph;
use charon::op::{SocketDomain, SocketType};

let graph = OpGraph::<Heap>::build(|build| {
    let socket = build.create_socket(SocketDomain::Ipv4, SocketType::Stream, &[]).unwrap();
    build.send_accepted(socket, IoBuf::try_heap(4).unwrap(), &[]).unwrap(); // not connected
    Ok::<_, charon::error::Error>(())
});
```
