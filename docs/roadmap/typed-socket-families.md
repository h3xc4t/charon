# Typed socket families and addresses

Unix-domain addresses and message routes are described in the
[socket catalogue](../sockets.md), including Windows stream support and
the rejection of Windows Unix datagrams.

## Implementation and acceptance

- [ ] Define sealed family, type and protocol combinations where a family
  restricts its types or protocols.
- [ ] After Unix-domain coverage, stage platform families from the [socket catalogue](../sockets.md), one slice per group below. Each slice adds the family's typed address, its valid types and protocols, capability probes and intact refusal where the target lacks it. AF_XDP ring execution has its own [plan](af-xdp.md).
  - [x] VM sockets (Linux and Apple `AF_VSOCK`): typed `VsockAddress` (CID and port), distinct from Hyper-V GUID pairs; creation, `Inline` bind and listen, connect and accept, local/peer decoding, refusals and duplicate mode restoration.
  - [ ] Hyper-V sockets: Windows and FreeBSD `AF_HYPERV` with a GUID-pair address distinct from `VsockAddress`; needs a Hyper-V host or guest to verify ([#42](https://github.com/h3xc4t/charon/pull/42)).
  - [x] Netlink and route: Linux `AF_NETLINK` (raw and datagram) and BSD and macOS `AF_ROUTE` (raw).
  - [x] Packet and CAN: Linux `AF_PACKET` raw/cooked and `AF_CAN` raw,
    ISO-TP and J1939 with classical/FD frame codecs; NetBSD's probed raw
    classical `AF_CAN` boundary. Typed addresses and names, protocol/type
    refusal, packet privilege refusal and frame validation are covered;
    native Linux and NetBSD runs remain in the
    [kernel checklist](../native-kernel-verification.md).
  - [x] Bluetooth: typed RFCOMM and L2CAP addresses, protocol/type validation, Unix sockaddr conversion for Linux, FreeBSD, NetBSD and DragonFly, and Windows RFCOMM. Windows L2CAP and Bluetooth datagram sockets are explicitly absent; IOCP probes `ConnectEx` and `AcceptEx` independently. Native adapter, permission, peer-loss and cancellation evidence remains in the [kernel checklist](../native-kernel-verification.md).
  - [x] [System sockets](../sockets.md#remaining-system-socket-families) cover macOS events, controls and NDRV plus Linux TIPC and IEEE 802.15.4. AF_ALG remains unavailable.
- [ ] For each new family, test address round-trips, intact capability
  refusal, bounded non-IP readiness and duplicated socket-mode restoration.
  Record results in the [native kernel checklist](../native-kernel-verification.md).

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Sockets](../sockets.md) · [Options](../options.md)
