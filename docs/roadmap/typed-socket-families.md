# Typed socket families and addresses

Unix-domain addresses and message routes are described in the
[socket catalogue](../sockets.md), including Windows stream support and
the rejection of Windows Unix datagrams.

## Implementation and acceptance

- [ ] Define sealed family, type and protocol combinations where a family
  restricts its types or protocols.
- [ ] After Unix-domain coverage, stage platform families from the [socket catalogue](../sockets.md), one slice per group below. Each slice adds the family's typed address, its valid types and protocols, capability probes and intact refusal where the target lacks it. AF_XDP ring execution has its own plan.
  - [x] VM sockets (Linux and Apple `AF_VSOCK`): typed `VsockAddress` (CID and port), distinct from Hyper-V GUID pairs; creation, `Inline` bind and listen, connect and accept, local/peer decoding, refusals and duplicate mode restoration.
  - [ ] Hyper-V sockets: Windows and FreeBSD `AF_HYPERV` with a GUID-pair address distinct from `VsockAddress`; needs a Hyper-V host or guest to verify ([#42](https://github.com/h3xc4t/charon/pull/42)).
  - [ ] Netlink and route: Linux `AF_NETLINK` (raw and datagram) and BSD and macOS `AF_ROUTE` (raw).
  - [ ] Packet and CAN: Linux `AF_PACKET` and `AF_CAN` (raw, ISO-TP, J1939) and NetBSD's limited `AF_CAN`. Both need privileges or interfaces; probe them on a native fixture.
  - [ ] Bluetooth: `AF_BLUETOOTH` (Linux and the BSDs) and Windows `AF_BTH`. Resolve address portability first.
  - [ ] Other system families (`AF_SYSTEM` and `AF_NDRV` on macOS, `AF_TIPC`, `AF_IEEE802154` and `AF_ALG` on Linux), each only when a caller needs it.
- [ ] For each new family, test address round-trips, intact capability
  refusal, bounded non-IP readiness and duplicated socket-mode restoration.
  Record results in the [native kernel checklist](../native-kernel-verification.md).

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Sockets](../sockets.md) · [Options](../options.md)
