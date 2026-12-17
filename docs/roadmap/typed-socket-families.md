# Typed socket families and addresses

Start with Unix-domain stream and datagram sockets. Use their typed address and protocol rules to establish how each target advertises a family.

## Implementation and acceptance

- [x] Unix-domain stream and datagram sockets: `SocketDomain::Unix`, `net::SocketAddress` and `net::UnixAddress` (paths everywhere, abstract names on Linux and Android). `sun_path` bounds are checked when the address is built. A connect to a path needs `Quirks::UNIX_PATH_CONNECT_MAY_BLOCK` (Q12, T1, P6); abstract names connect without it. DNS takes the IP-only `IpFamily`. Windows `AF_UNIX` stream transport is shipped for cross-process handle transfer (`SendHandles`/`RecvHandles`). Tests: `src/net.rs`, `engine::unix_tests::unix_domain`.
- [ ] Define sealed family, type and protocol combinations once a family restricts its types or protocols; every shipped pair is valid today. General Windows `AF_UNIX` stream socket creation/accept/connect remains open beyond handle transfer.
- [ ] After Unix-domain coverage, stage platform families from the [socket catalogue](../sockets.md), one slice per group below. Each slice adds the family's typed address, its valid types and protocols, capability probes and intact refusal where the target lacks it. AF_XDP ring execution has its own plan.
  - [ ] VM sockets: `AF_VSOCK` (Linux, macOS, FreeBSD guest) and Windows `AF_HYPERV`. Settle whether one portable address covers both.
  - [ ] Netlink and route: Linux `AF_NETLINK` (raw and datagram) and BSD and macOS `AF_ROUTE` (raw).
  - [ ] Packet and CAN: Linux `AF_PACKET` and `AF_CAN` (raw, ISO-TP, J1939) and NetBSD's limited `AF_CAN`. Both need privileges or interfaces; probe them on a native fixture.
  - [ ] Bluetooth: `AF_BLUETOOTH` (Linux and the BSDs) and Windows `AF_BTH`. Resolve address portability first.
  - [ ] Other system families (`AF_SYSTEM` and `AF_NDRV` on macOS, `AF_TIPC`, `AF_IEEE802154` and `AF_ALG` on Linux), each only when a caller needs it.
- [ ] Pin socket creation and address round-trips, intact refusal for missing capabilities, non-IP blocking bounds and kqueue mode restoration for duplicated descriptors. Verify on each native target before adding coverage. Unix-domain creation, path and abstract round-trips, the pool-only path bind, intact refusals, both sides of Q12, family mismatches, `sun_path` boundaries and the full-backlog failure (Linux `EAGAIN`, FreeBSD `ECONNREFUSED`) are pinned; native runs are tracked in the [native kernel checklist](../native-kernel-verification.md).

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Sockets](../sockets.md) · [Options](../options.md)
