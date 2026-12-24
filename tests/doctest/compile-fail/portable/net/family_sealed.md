```compile_fail,E0603
use charon::net::family::{Family, sealed};
use charon::op::SocketDomain;

#[derive(Clone, Copy)]
struct Mine;
impl sealed::Sealed for Mine {}
impl Family for Mine {
    fn domain(self) -> SocketDomain {
        SocketDomain::Ipv4
    }
}
```

```compile_fail,E0277
use charon::net::family::Type;
use charon::op::SocketType;

#[derive(Clone, Copy)]
struct Mine;
impl Type for Mine {
    const VALUE: SocketType = SocketType::Raw;
}
```
