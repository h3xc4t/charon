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

## Carrier checklist

| Carrier | Targets and adaptation |
|---|---|
| IPv4, IPv6 | All networked targets. Keep UDP interoperable. Test TCP as a framed tunnel, SCTP message mode with complete-record checks, and raw IP only with an agreed protocol and validated IP envelope. |
| Local sockets and socket pairs | Linux, Apple, BSDs, illumos and Solaris. Datagram and sequenced packet use records where available. Stream uses framing, including Windows AF_UNIX. Test connected unnamed peers, filesystem names and exact Linux abstract names. |
| Pipes, FIFOs and local streams | Unix, Windows and Redox where available. Pair one-way pipes, frame byte-mode named pipes, and reassemble Windows message-mode reads through the final chunk. Require exclusive writers or atomic framing. |
| VM sockets | Linux and Apple vsock, Windows and FreeBSD Hyper-V sockets. Frame streams. Probe actual datagram or sequenced-packet support per hypervisor. Include VM, service, port and incarnation in peer identity. |
| Bluetooth | Linux, FreeBSD, NetBSD and DragonFlyBSD where supported. L2CAP sequenced packets use negotiated record size or segmentation. Frame RFCOMM, including Windows AF_BTH. Never assume a Windows L2CAP socket. |
| CAN XL | Linux SocketCAN. Direct records only when the negotiated XL payload after encapsulation fits. Validate interface, addressing, SDT, acceptance field, length and peer mapping. Test XL independently of FD. |
| CAN ISO-TP and J1939 | Linux. Prefer kernel reassembly. Verify PDU limits, paired addresses, PGN and session semantics, flow control, timeouts and peer loss. Require unicast and a bidirectional path. |
| Classical CAN and CAN FD | Linux and supported NetBSD raw CAN variants. Segment explicitly or use a native transport above. Test 8-byte and 64-byte limits separately, arbitration ID reuse, loopback echoes, bus-off and missing fragments. Never infer identity from CAN ID alone. |
| IEEE 802.15.4 | Linux. Require bounded lower-layer reassembly and stable PAN and peer addresses. Test simulated radios before hardware. Use standard UDP where an IP adaptation already supplies it. |
| TIPC | Linux. Test DGRAM, RDM and SEQPACKET records and framed STREAM. Pin the resolved peer rather than a load-balanced service name. Exclude topology notifications. |
| Netlink | Linux NETLINK_USERSOCK unicast only. Validate sender port, namespace and lifetime, alignment and each message length. Exclude kernel protocol families, multicast and notification traffic. |
| Ethernet and packet queues | Linux AF_PACKET raw/cooked, PACKET_MMAP and AF_XDP, Apple NDRV, bidirectional BPF on Apple/BSDs, netmap, illumos/Solaris DLPI and equivalent Windows device drivers where available. Require a private protocol discriminator, interface, VLAN, peer, exact payload length and transmit capability. Filter outgoing echoes. |
| TUN/TAP and virtual interfaces | Prefer ordinary IP UDP above the tunnel. A userspace tunnel peer can instead exchange validated IP or Ethernet records. Exclude control descriptors and capture-only interfaces. |
| InfiniBand and RDMA | UD messages with explicit path, QP, payload capacity and completion validation. Account for receive headers. RC/UC SEND or shared rings need explicit record ownership and credits. One-sided memory access alone supplies no packet queue. Test IPoIB separately as UDP. |
| Process message channels | Evaluate paired POSIX/System V queues, Apple Mach messages, Windows ALPC or paired mailslots, and STREAMS message paths on illumos/Solaris. Require bounded complete records and trusted reply addressing. Reject or dispose of unexpected rights. |
| Shared memory | POSIX/System V shared memory, memfd, Windows sections, Apple shared mappings or VM shared regions need paired queues, lengths, publication ordering, wakeups and generation checks. A mapping or descriptor handoff alone is insufficient. |
| Redox schemes | Probe network and IPC descriptors independently. Use records only with documented boundaries. Frame pipes and ordered scheme streams. Check cancellation through the event scheme. |
| UART, USB, SPI and I²C | Only cooperating peers with bidirectional transport. Frame ordered streams, add resynchronization for byte loss, segment small transfers, and provide polling or credits for host-initiated buses. Exclude arbitrary device commands. |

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
