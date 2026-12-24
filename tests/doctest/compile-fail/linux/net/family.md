```compile_fail,E0277
use charon::buf::Heap;
use charon::net::NetlinkProtocol;
use charon::net::family::{Netlink, Stream};
use charon::op::SyscallOp;

drop(SyscallOp::<Heap>::socket(Netlink(NetlinkProtocol::Route), Stream, None));
```
