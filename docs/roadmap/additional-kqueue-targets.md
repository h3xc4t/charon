# OpenBSD and NetBSD kqueue: remaining work

Both targets build the kqueue driver and pass the native suite, NetBSD
11.1 at the MSRV and an OpenBSD 8.0 snapshot on its packaged Rust
([coverage](../coverage.md#kqueue)). Planned:

- [ ] Pin each target's UDP packet-info, source selection and truncation
  controls natively, then route ordinary `SendMsg` and `RecvMsg` as on
  FreeBSD kqueue.
- [ ] Repeat the native OpenBSD suite at the MSRV once OpenBSD packages it
  (the recorded run used Rust 1.99.1).
- [ ] Test notifier saturation and missed-wake races before admitting
  mixed worker and primary traffic.

Update the affected architecture, coverage and quirks alongside each route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Coverage](../coverage.md) · [Quirks](../quirks.md)

[OpenBSD kqueue](https://man.openbsd.org/kqueue.2) · [NetBSD kqueue](https://man.netbsd.org/kqueue.2)
