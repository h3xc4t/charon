# QUIC across socket and IPC transports

[QUIC](../quic.md) defines the implemented fixed-peer API and ordered
framing. The [socket catalogue](../sockets.md) defines native availability.
The table below is the implementation and test scope. A candidate needs a
native probe and a peer fixture before it can be advertised. Only UDP/IP
is standard [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html) QUIC.
Every other profile requires agreement at both ends.

## Admission

- **Record** carries one intact QUIC packet. Require at least 1200 bytes
  in both directions after headers, explicit truncation detection, and a
  stable reply path. Strip device metadata, ancillary data and padding.
- **Stream** uses explicit ordered framing. Handle partial or coalesced
  reads, short writes, EOF mid-frame and full-duplex backpressure. Reliable
  streams retain head-of-line blocking even for QUIC DATAGRAM frames.
- **Segmented** restores complete records below QUIC. Prefer native
  reassembly. Otherwise require a versioned link format, per-peer message
  IDs, length and fragment bounds, expiry, duplicate and overlap handling,
  and a fixed memory budget. Never feed fragments directly into QUIC.
- **Conditional** means the device or OS must supply a usable peer data
  plane. Refuse missing reverse paths, ambiguous sources and unbounded
  queues. Never repurpose a kernel control channel as a peer transport.

[Local sockets and pipes](../quic.md#local-sockets-and-pipes) use `quic::Local`
on the supported QUIC targets. [IP carriers](../quic.md#ip-carriers)
cover UDP, framed TCP, raw envelopes and Linux SCTP. Other systems
require a QUIC provider port.

## Carrier checklist

| Carrier | Targets and adaptation |
|---|---|
| VM sockets | Linux and Apple vsock, Windows and FreeBSD Hyper-V sockets. Frame streams. Probe actual datagram or sequenced-packet support per hypervisor. Include VM, service and port in peer identity. No system reports a guest restart in it, so the caller drops the path on one. |
| Bluetooth | Linux, FreeBSD, NetBSD and DragonFlyBSD where supported. L2CAP sequenced packets carry segmented records sized to the negotiated MTU. Frame RFCOMM, including Windows AF_BTH. Never assume a Windows L2CAP socket. |
| CAN XL | Linux SocketCAN. One packet per frame. Validates priority, SDT, acceptance field, flags and length, and probes the kernel option and interface MTU. |
| CAN ISO-TP and J1939 | Linux. Kernel reassembly, one packet per PDU. Pins the ISO-TP identifier pair or the J1939 peer and refuses broadcast and one-way modes. |
| Classical CAN and CAN FD | Linux. Compact fragments of 4 and 60 packet bytes in reserved identifiers. NetBSD raw CAN needs a QUIC provider and a kernel built with `options CAN`. Never infer identity from CAN ID alone. |
| IEEE 802.15.4 | Linux. Segmented records between two short or extended addresses, checked on each frame. Verified on simulated radios. Use standard UDP where a 6LoWPAN interface already supplies it. |
| TIPC | Linux. One packet per DGRAM, RDM or SEQPACKET record, or framed STREAM. Pins the resolved socket, not the service name. Topology events stay on a socket of their own. |
| Netlink | Linux `NETLINK_USERSOCK` unicast between two ports of one network namespace. One packet per message. Checks the sender, its socket, the alignment and the length. Refuses multicast and kernel traffic. |
| Ethernet | One packet per frame between two hardware addresses and an optional VLAN, over Linux `AF_PACKET` sockets and `PACKET_MMAP` rings and `AF_XDP` queues, BPF on macOS, FreeBSD, NetBSD and OpenBSD, macOS NDRV and FreeBSD netmap. Windows has no driver that sends. |
| TUN/TAP and virtual interfaces | A program behind a virtual interface exchanges validated IP packets (Linux, macOS, FreeBSD, NetBSD, OpenBSD) or Ethernet frames (all but macOS). Use ordinary IP UDP above the tunnel elsewhere. Windows needs a driver such as Wintun, which is not loaded. |
| InfiniBand and RDMA | Linux. One packet per message of a reliable connection, with credits so that a message always finds room. One packet per unreliable datagram between two sockets, on ports with an MTU of 2048 bytes or more. Verified on the software device `rdma_rxe`. Test IPoIB separately as UDP. |
| Process message channels | Paired POSIX queues on Linux and FreeBSD, System V queues on Linux, FreeBSD and macOS, Mach ports on macOS and mailslots on Windows. One packet per message. Refuses other messages and releases unexpected rights. STREAMS pipes need a QUIC target on illumos or Solaris. ALPC has no documented interface. |
| Shared memory | `SharedQueue` puts two bounded packet queues in a descriptor-backed object, a Windows section or other memory both ends map. System V segments cannot be passed on. No test crosses a hypervisor boundary. |
| Redox schemes | Framed packets over nonblocking pipes, Unix streams and IPv4 TCP, driven by the event scheme. `Endpoint` runs over IPv4 UDP. Shared memory between processes and records over other schemes are open. |
| UART, USB, SPI and I²C | [Serial lines](../quic.md#serial-lines) have a framing that recovers from noise, tested on pseudoterminals. [USB bulk endpoints](../quic.md#usb-bulk-endpoints) carry one packet per transfer, tested on an emulated device. Open: physical UART and USB devices and their unplugging, and paired SPI and I²C transactions with polling or credits, which need cooperating hardware. Exclude arbitrary device commands. |

No generic peer route exists through AF_ROUTE, kernel Netlink services,
AF_ALG, kernel-event sockets, controller lookup, readiness descriptors,
signals, arbitrary RPC doors or handle transfer alone. A service that
explicitly implements a duplex packet tunnel can qualify independently.
Multicast, broadcast and listen sockets need a distinct unicast peer path.

## Delivery and verification

- [x] Share packet processing, Retry, TLS, timers and application streams
  across registered UDP and fixed-peer carriers. Exercise connected Unix
  datagrams and framed pipes, lost Initial recovery and retained output.
- [ ] Probe each candidate on Linux, macOS, Windows, FreeBSD, OpenBSD,
  NetBSD, DragonFlyBSD, illumos, Solaris and Redox as applicable. Record
  build support, native results and unavailable equipment separately in
  [native verification](../native-kernel-verification.md) and #42.
- [ ] Generalize engine message I/O to retain typed destinations and return
  source names, truncation status and ownership on terminal completion.
  Test stale IDs, capacity refusal, cancellation, peer shutdown, scoped
  teardown and descriptor counts. Keep path lookup off Inline. Never
  silently adopt rights or expose synthetic addresses as native routes.
- [ ] Bound peer admission before parsing. Isolate Retry and NEW_TOKEN
  authority per endpoint and peer incarnation. Refuse spoofing, address
  reuse and migration across paths. Use a connected channel when a name
  cannot establish continuity. Preserve certificate checks, amplification
  limits and pacing. Keep IP offloads and TCP kTLS out of private profiles.
- [ ] Verify bidirectional streams, DATAGRAM frames, independent UDP
  interoperability, simultaneous peers, loss, reordering, resets, malformed
  envelopes, maximum payloads and one-byte-over limits. Exercise segmented
  paths under fragment loss, duplicate delivery, exhaustion and expiry.

Sources include the [Linux CAN ABI](https://github.com/torvalds/linux/blob/master/include/uapi/linux/can.h),
[ISO-TP](https://docs.kernel.org/networking/iso15765-2.html),
[J1939](https://docs.kernel.org/networking/j1939.html) and
[Netlink](https://man7.org/linux/man-pages/man7/netlink.7.html).
