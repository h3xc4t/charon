# charon-xdp-timestamps

A BPF program that notes when a network interface received each frame, for charon's
`XdpSocket::open_stamped` on Linux 6.3 and later:

```rust,ignore
let socket = XdpSocket::open_stamped("eth0", config, charon_xdp_timestamps::PROGRAM)?;
```

Linux lets only programs under a licence compatible with the GPL ask an interface for its
time stamps. So this program is under the GPL, version 2 or later ([LICENSE](LICENSE)), and
in a crate of its own.

charon itself stays under MIT or Apache-2.0. It does not depend on this crate and holds
none of its code. It loads the program that its caller passes, and the kernel runs it. An
application that depends on this crate distributes GPL code with its binary.
