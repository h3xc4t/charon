# Linux AF_XDP backend

Start with one socket and queue on an isolated fixture. Depend on typed sockets for the public address and capability model.

## Implementation and acceptance

- [ ] Define frame ownership across UMEM fill, RX, TX and completion rings. Keep metadata out of the frame area and prove ring arithmetic and generation transitions before wiring pointers.
- [ ] Probe copy and zero-copy modes and expose the selected mode. Check readiness and wakeup semantics, capacity and partial admission without substituting a copying route for an explicit zero-copy request.
- [ ] Verify RX/TX, frame recycling, exhausted queues, pending teardown and unsupported device modes on native Linux. Add hardware zero-copy coverage only with a compatible NIC fixture.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Sockets](../sockets.md) · [Verification](../verification.md)

[Linux AF_XDP documentation](https://www.kernel.org/doc/html/latest/networking/af_xdp.html)
