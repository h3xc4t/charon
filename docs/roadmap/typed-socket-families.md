# Typed socket families and addresses

Start with Unix-domain stream and datagram sockets. Use their typed address and protocol rules to establish how each target advertises a family.

## Implementation and acceptance

- [ ] Define sealed family, type, protocol and address combinations. Include Linux abstract Unix addresses and pathname-only systems in admission tests. Gate unavailable combinations at the narrowest applicable target boundary.
- [ ] After Unix-domain coverage, stage platform families from the socket catalogue. Group packet and CAN, netlink and route, Bluetooth, VM sockets, and other system families by their address and capability requirements. AF_XDP ring execution has its own plan.
- [ ] Pin socket creation and address round-trips, intact refusal for missing capabilities, non-IP blocking bounds and kqueue mode restoration for duplicated descriptors. Verify on each native target before adding coverage.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Sockets](../sockets.md) · [Options](../options.md)
