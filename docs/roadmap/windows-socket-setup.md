# Windows socket registration and setup

Establish the IOCP socket lifecycle that Windows protocol, ancillary and RIO work can build on. Reuse the connect setup contract established in PR #19.

## Implementation and acceptance

- [ ] Start with registered IPv4 and IPv6 TCP sockets. Define ownership and one-time associated-handle registration. Probe per-provider extensions and check which creation flags and socket kinds they require.
- [ ] Stage typed Socket/Bind/Listen, then Accept and Connect using the existing IOCP model. Check context updates, accepted-socket ownership, option inheritance, post-connect setup failures and Shutdown semantics.
- [ ] Prove one terminal event for immediate and pending results, cancellation and teardown. Verify registration refusal and retry, capacity, IPv4 and IPv6 loopback, and the explicit support boundary for non-IP extension routes.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Options](../options.md) · [Sockets](../sockets.md) · [Architecture](../architecture.md)
