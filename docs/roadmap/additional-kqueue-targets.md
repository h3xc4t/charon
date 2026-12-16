# OpenBSD and NetBSD kqueue: remaining work

Both targets build the kqueue driver; NetBSD 11.1 passes the native suite
([coverage](../coverage.md#kqueue)). Planned:

- [ ] Pin each target's UDP packet-info, source selection and truncation
  controls natively, then route ordinary `SendMsg` and `RecvMsg` as on
  FreeBSD kqueue.
- [ ] Add NetBSD and OpenBSD `fcntl` command tables for `RawFcntl`.
- [ ] Run the native suite on OpenBSD once its packaged Rust reaches the
  MSRV, then record the run and confirm the OpenBSD cells.
- [ ] Test notifier saturation and missed-wake races before admitting
  mixed worker and primary traffic.

Update the affected architecture, coverage and quirks alongside each route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Coverage](../coverage.md) · [Quirks](../quirks.md)

[OpenBSD kqueue](https://man.openbsd.org/kqueue.2) · [NetBSD kqueue](https://man.netbsd.org/kqueue.2)
