```
use charon::buf::Heap;
use charon::net::family::{Ipv4, Stream};
use charon::op::{SocketDomain, SocketType, SyscallOp};

let op = SyscallOp::<Heap>::socket(Ipv4, Stream, None);
assert!(matches!(
    op,
    SyscallOp::Socket { domain: SocketDomain::Ipv4, kind: SocketType::Stream, setup: None }
));
```
