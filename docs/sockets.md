# Sockets per system

Catalogue of operating-system socket families (`AF_*`) and socket types
(`SOCK_*`), mapped onto charon's three-tier
configuration model, operations, resource kinds and quirks
(`docs/architecture.md`).

**Built today:** `Socket`, `Bind`, `Listen`, `Connect` and `Accept` cover
IPv4, IPv6, Unix-domain sockets (`SocketDomain::Ipv4`, `Ipv6`, `Unix`)
with `SOCK_STREAM` and `SOCK_DGRAM` (`SocketType::Stream`, `Datagram`),
and, on Linux and Apple, VM sockets (`SocketDomain::Vsock`) over stream
transports (`AF_VSOCK`), on Windows and FreeBSD, Hyper-V stream sockets
(`SocketDomain::HyperV`, `AF_HYPERV`), plus Linux Netlink (`SocketDomain::Netlink`,
`AF_NETLINK` with `Datagram` and `Raw`), BSD/Apple/Solaris/illumos
routing sockets (`SocketDomain::Route`, `AF_ROUTE` with `SocketType::Raw`),
Linux packet sockets (`SocketDomain::Packet`, raw or cooked) and Linux/NetBSD
CAN sockets (`SocketDomain::Can`, raw CAN on NetBSD; raw, ISO-TP and J1939 on
Linux), and Bluetooth sockets (`SocketDomain::Bluetooth`): RFCOMM streams and L2CAP
sequenced packets on Linux and the supported BSD targets, and RFCOMM streams
on Windows. Linux also has TIPC (`SocketDomain::Tipc`) and IEEE 802.15.4
(`SocketDomain::Ieee802154`), and macOS kernel events, kernel controls and
`AF_NDRV` (`SocketDomain::KernelEvent`, `KernelControl`, `Ndrv`).
`net::family` lists the socket types of each family. `net::BluetoothAddress` validates RFCOMM channels and L2CAP
PSMs; Windows L2CAP is not implemented. `Send`, `Recv`, `Shutdown` and
`SendZeroCopy` also run on connected or registered descriptors. `Bind` and
`Connect` take a `net::SocketAddress`: an IP address, a
`net::UnixAddress` path or Linux abstract name, (on Linux and Apple) a
`net::VsockAddress`, (on Windows and FreeBSD) a `net::HyperVAddress`,
a Linux `net::NetlinkAddress` or `net::PacketAddress`,
or a Linux/NetBSD `net::CanAddress`, or a `net::BluetoothAddress`. `Inline`
binds and listens on IP, Unix-domain, Linux/Apple VM, Hyper-V and supported
Unix Bluetooth sockets, except a bind to a Unix-domain path, which creates
a file and runs on the pool, and a bind to `NetlinkAddress`, which declines
`Inline` under P6 and runs on the pool. Packet and CAN binds likewise run
on the pool. Linux CAN name decoding uses protocol-specific returned
lengths and checks the socket type or ISO-TP option when `SO_PROTOCOL`
reports zero. Windows `Inline` binds and listens on RFCOMM sockets; IOCP uses
`AcceptEx` and `ConnectEx` only when Winsock exposes each extension, as it
does for Hyper-V sockets.
The primary connects to an abstract name, a `VsockAddress`, a
`NetlinkAddress` or a Bluetooth address by default and to a Unix-domain path only with
`Quirks::UNIX_PATH_CONNECT_MAY_BLOCK` (Q12, `docs/quirks.md`), since the
kernel looks the path up during `submit`. On a macOS host outside a
Virtualization.framework guest, `AF_VSOCK` socket creation fails with
`ENODEV` (`NoEffect`). `SyscallOp::socket` takes a family and a type of
`net::family`, and a pair that the system does not have does not compile.
`SyscallOp::Socket` takes any pair and checks it at run time.
On Redox, the event-scheme primary runs `Read`, `Write`, `Send` and `Recv`
on connected nonblocking stream sockets, and `Accept` on listeners. It uses raw
nonblocking kernel transfers to preserve buffer ownership. `SendMsg` and `RecvMsg` run
on nonblocking IPv4 UDP sockets, [within limits](quirks.md#udp-on-redox). IP `connect` in relibc
replaces the descriptor rather than changing its shared open-file description,
so `Connect` has no route.
Linux packet and CAN addresses use the ordinary bind/connect conversion;
the kernel decides whether a particular protocol supports `connect`.
On Linux, `PacketProtocol` selects the `AF_PACKET` protocol and
`PacketAddress` selects an optional interface. `SocketType::Raw` carries
link-layer headers; `SocketType::Datagram` is cooked and omits them. Opening
either packet socket requires `CAP_NET_RAW`. `CanProtocol` selects raw CAN,
ISO-TP or J1939; `CanAddress` carries the interface and protocol-specific
IDs or J1939 fields. `CanFrame` validates classical CAN frames on Linux and
NetBSD and CAN FD frames on Linux; `CanXlFrame` validates CAN XL frames there. NetBSD exposes only raw classical CAN;
socket creation probes the kernel and may return `Unsupported`. `XdpSocket` creates
`AF_XDP` sockets.

#### Packet rings (Linux)

`PacketReceiveRing` and `PacketTransmitRing` in `charon::net` move link-layer
frames of one interface through memory shared with the kernel (`PACKET_MMAP`,
`TPACKET_V3`). Both need `CAP_NET_RAW`. Each has a socket of its own and makes no
engine operations.

- **Receive:** wait until the ring is readable, then call `next_block` until it
  returns `None`. The frames of a block stay valid until the next call to
  `next_packet`; dropping the block gives it back. The kernel copies each frame into the
  ring. When every block is full it drops frames, and `statistics` counts them.
- **Hardware time stamps:** `PacketReceiveRing::prefer_hardware_time` takes a frame's time
  from the interface's clock, and `RingPacket::hardware_time` tells whether it did. The
  interface must be set to stamp received frames, which charon does not change.
- **Fanout:** `join_fanout` puts receive rings of one interface and protocol in a
  group, for instance one ring per thread. Each frame then goes to one ring, which
  `PacketFanout` picks: by flow hash, in turn, by CPU or device queue, at random, or
  the next one when a ring is full. A ring gets every frame until it joins.
- **Transmit:** write each frame in place with `next_frame` and `commit`, then
  call `send` once for all of them. The interface reads the frames from the ring.
  Nothing tells when a frame is free again, so retry on a timer
  ([quirks](quirks.md#packet-rings-linux)).

#### AF_XDP sockets (Linux)

`XdpSocket` takes one queue of one interface. Its frame memory is its own or shared with
the sockets opened together with it. It needs `CAP_NET_RAW`, `CAP_NET_ADMIN` and `CAP_BPF`.

- **It takes the queue away from the host.** It attaches an XDP program that sends
  the queue's frames to the socket and passes those of other queues on. Dropping the
  socket detaches it. An interface that has an XDP program is refused with `EBUSY`.
- **`XdpMode` is what you get.** `ZeroCopy` fails with `EOPNOTSUPP` if the driver has
  no support. It never turns into `Copy`.
- **Receive:** wait until the socket is readable, then call `next_received` until it
  returns `None`. Dropping a frame frees its memory.
- **Transmit:** `next_frame`, write in place, `commit`, then `send` once for all.
  When no frame is free, call `send` and retry on a timer.
- Each direction has its own frames, so neither can starve the other. A frame is at
  most 4096 bytes to send and 3840 to receive with `XdpParts::One`, and longer frames
  are dropped.
- **Longer frames:** `XdpParts::Many` (Linux 6.6) splits a frame into parts, each with
  memory of its own. Receive until `XdpReceived::continues` is false. To send, call
  `commit_part` for every part but the last and `commit` for that one, up to
  `XdpSocket::PARTS_LIMIT` parts. Linux sends nothing of a frame before its last part.
  With `XdpMode::ZeroCopy` the interface can allow fewer parts, and Linux drops a frame
  that has more.
- **Forwarding without a copy:** `XdpSocket::open_shared` opens one socket for each of
  several interfaces over one memory (Linux 5.10). `XdpReceived::forward` queues a
  received frame on another of them, after a change through `bytes_mut` if wanted, and
  `send` sends it. The other socket gives a free frame in exchange, so neither ever has
  fewer. A refused frame comes back in `XdpNotForwarded`; `Busy` means that the other
  socket has no free frame.
- **Receive time stamps:** `XdpSocket::open_stamped` takes an `XdpProgram` that asks the
  interface when it received each frame. `XdpReceived::timestamp` returns that in
  nanoseconds of the interface's own clock, or `None` if it does not say. It needs Linux
  6.3 with BTF and a driver that runs XDP programs itself. The interface must also be set
  to stamp frames. Linux lets only programs under a GPL-compatible licence ask, so charon
  holds none: [`charon-xdp-timestamps`](../xdp-timestamps/README.md) in this repository is
  one, under the GPL. A veth interface runs it and gives no stamp.

#### RDMA connections (Linux)

With the `rdma` feature, `RdmaEndpoint` and `RdmaConnection` exchange messages over a
reliable connection of `libibverbs`. The library is loaded at run time, and without it
`open` returns `Unsupported`. It needs 64-bit Linux.

- **Connect:** `open` the device on both ends, exchange each `RdmaAddress` by other
  means, then `connect`. Nothing here proves who the peer is or encrypts a message.
- **Messages** land in the ones this end offers. By default the peer gets no right to
  read or write memory by itself.
- **One-sided access:** before connecting, `RdmaEndpoint::share` gives the peer read or
  write access, or both, to one new range of memory. Send its `RdmaWindow` to the peer,
  which uses it with `RdmaMessage::write_remote` and `read_remote`, and takes finished
  reads with `next_read`. The owner copies bytes in and out with `window_read` and
  `window_write`, since the peer can change them at any time. The access ends with the
  connection.
- **A finished write says nothing to the owner.** Send a message after it: once that
  arrives, the written bytes are there.
- **Receive:** `arm`, call `next_received` until it returns `None`, then wait until the
  descriptor is readable. Dropping a message offers its memory again.
- **Send:** `next_message`, write in place, `send`. When no message is free, retry on a
  timer.
- **The first error ends the connection**, and every later call returns it. Only a send
  finds out that the peer is gone: `TimedOut` if it does not answer, `Busy` if it offers
  no message for too long. An access that the peer did not allow is `PermissionDenied`.
- The memory is pinned and counts against `RLIMIT_MEMLOCK`.
- **QUIC:** [`quic::RdmaLink`](quic.md#rdma-connections) carries packets over a connection
  and limits what is under way.

#### RDMA datagrams (Linux)

`RdmaDatagramSocket` sends datagrams to any number of peers over one unreliable queue
pair, under the same conditions as a connection.

- **Open and use:** a socket receives as soon as it is open. Tell others its
  `RdmaDatagramAddress` by other means, and turn theirs into an `RdmaPeer` with
  `add_peer`. `remove_peer` is `Busy` while the device still sends to that peer.
- **Answer:** `RdmaDatagram::sender` is an address for `add_peer`. It assumes that the
  sender uses this socket's key, and the sender can lie.
- **The key** keeps other sockets' datagrams out by mistake, not by force: it crosses
  the network in the clear.
- **A datagram is lost without a word** if the receiver has no free message or another key,
  or if it is longer than the MTU of the way. `limit` is this port's MTU. None of
  this ends the socket.
- Receiving, sending and pinned memory work as for a connection.

On Windows, `Unix` is stream-only: a `Unix` datagram socket is
`Unsupported`. The pool binds a path on a registered socket; `Inline`
listens on an unregistered one, since a registered socket keeps its
kind, so a listener is unregistered after its bind and registered again
with `register_as::<Listener>`. IOCP accepts with `AcceptEx`. Under Q12
it connects to a path with a blocking `connect` during `submit`,
because `ConnectEx` needs a bound socket and `AF_UNIX` has no automatic
bind; on a nonblocking socket it waits with `WSAPoll`. Windows has no abstract
names. The tables below catalogue OS capabilities, not implementation status;
see [coverage](coverage.md) for remaining routes.

**Hyper-V sockets** connect a Hyper-V host with its guests. On Windows
`HyperVAddress::new` takes a partition (`HyperVId::PARENT`, `CHILDREN`,
`LOOPBACK`, `ANY` or a VM's GUID) and a service GUID. A guest reaches only
services the host registers under `GuestCommunicationServices`. On FreeBSD
`HyperVAddress::new` takes a port and the other end is always the host.
`HyperVId::from_port` gives the service GUID that Linux and FreeBSD guests
address by that port. See [names and limits](quirks.md#socket-families-and-privileges).

`Engine::peer_identity` tells who holds the other end of a connected
Unix-domain stream: process, user and group on Linux and Apple systems, user
and group on the BSDs, the process on Windows, and `Unsupported` on illumos,
Solaris and Redox. The system records it at connect time. A process number
can belong to another process later, so do not grant rights by it alone.

`Engine::local_address` and `Engine::peer_address` read a socket's own
and its peer's name (`getsockname`, `getpeername`) as a
`net::SocketName`: an IP address and port, a `UnixAddress`,
`Unnamed` for a Unix-domain socket never bound, (on Linux and Apple) a
`VsockAddress` (a connected Linux VSOCK client reports `CID_ANY` for its
local CID), (on Windows and FreeBSD) a `HyperVAddress`, a Linux `NetlinkAddress`, `PacketAddress` or
`SocketName::Tipc`, or a Linux/NetBSD `CanAddress`. They take a borrowed or
registered target, never wait and change nothing. An accepted socket's
peer is read the same way after `Accept`; the completion carries only
the socket. The kernel's bytes are decoded as integers: the family
first, then only the reported length, a path up to its first NUL
(OpenBSD reports the whole `sun_path`), and on Linux a leading NUL as
an abstract name. On Windows a socket neither bound nor connected has
no local name (`InvalidInput`, `WSAEINVAL`); on Unix an unbound IP
socket reports the wildcard address.

`SendMsg` sends one IPv4 or IPv6 UDP datagram, or one batch split by
`SendSegmentation::Offload` ([options](options.md#tier-1-most-systems)), through Linux io_uring,
Linux epoll, FreeBSD, NetBSD or OpenBSD kqueue, macOS kqueue on a macOS
11 or newer deployment, illumos event ports or Windows IOCP. It accepts up to `MAX_IOV` payload segments,
an explicit destination or connected peer, and optional source address
and interface packet info. An empty list
sends a zero-byte datagram. The engine checks socket family, type and
protocol before submission, and returns source buffers unchanged at
completion. FreeBSD, NetBSD and OpenBSD IPv4 send the source with
`IP_SENDSRCADDR`: it applies only on a wildcard-bound socket, and an
interface selection is refused before sending. NetBSD has no
`SO_PROTOCOL` and rustix reads it on neither, so there any internet
datagram socket counts as UDP, the only datagram protocol both kernels
offer in those families.
Windows requires a registered overlapped UDP socket.

`transmit_time` sets the requested transmit time of one send as an
`SCM_TXTIME` record, on the clock the socket chose with `SO_TXTIME`
(`LinuxSocketSetup::txtime`). Only Linux has it: other systems refuse
it with `Unsupported` before sending, and a Linux socket without
`SO_TXTIME` fails with `InvalidInput`, sending nothing
([quirks](quirks.md)). A time past `u64::MAX` nanoseconds is refused
with `InvalidInput`. Send completion reports kernel acceptance. Pacing
requires a qdisc that honours the timestamp. Software ETF dequeues at
the timestamp minus its configured delta. See the [native fixture](native-kernel-verification.md#software-etf-fixture).

`NetOp::lower` preserves stream byte counts and datagram boundaries in
the engine's ordinary completions. It also accepts registered listeners
for `Accept` and IP peers for `Connect`. Use the lowered operation
directly or add it to an operation graph. A requested UDP offload keeps
its native-only contract.

`RecvMsg` receives one IPv4 or IPv6 UDP datagram, or one coalesced batch
(below), through Linux io_uring,
Linux epoll, FreeBSD, NetBSD or OpenBSD kqueue, macOS kqueue, illumos
event ports or Windows IOCP. It returns
the source address, the copied bytes across the supplied writable
segments, and a payload-truncation flag. Select
`ReceiveControl::PacketInfo` to collect destination and interface info.
The caller enables `IP_PKTINFO` (`IP_RECVDSTADDR` on FreeBSD, NetBSD and
OpenBSD) for IPv4 or `IPV6_RECVPKTINFO` (`IPV6_PKTINFO` on Windows) for
IPv6, or sets the `PKTINFO` setup flag. FreeBSD, NetBSD and OpenBSD IPv4
report the destination only. Native NetBSD 11.1 and OpenBSD 8.0 snapshot
runs pass the datagram message tests. Windows requires a registered overlapped
UDP socket.
Control truncation is independent of payload truncation. The bounded
control buffer holds one packet-info record, one hop-limit and one
traffic-class record, on Linux and Windows one segment-size record, and
on Unix one receive timestamp. Other controls may fill it and cause
truncation.
The engine rejects Unix datagram sockets before reading, so it cannot
install queued descriptor rights.

With receive coalescing enabled (`SocketFlags::UDP_GRO` or
`ConnectFlags::UDP_GRO`: `UDP_GRO` on Linux, `UDP_RECV_MAX_COALESCED_SIZE`
on Windows), one completion can carry several datagrams of one flow.
`ReceivedMessage::segments` reports `Single`, `Coalesced(size)` from the
`UDP_GRO` or `UDP_COALESCED_INFO` record, or `Unknown` when truncated or
malformed control data may have dropped that record. Every receive
supplies the control buffer, whatever `ReceiveControl` says, so the size
is not lost. `ReceivedMessage::datagrams` splits the received bytes
into datagram ranges, including one empty range for an empty datagram.
A coalesced receive larger than the buffers sets `payload_truncated`: the
last range is cut short and later datagrams are discarded, as one
terminal outcome. Size the buffers for the coalescing limit to avoid it.
Other systems never coalesce and report `Single`.

Three setup flags add per-datagram values to `ReceivedMessage`, decoded
whatever `ReceiveControl` says:

These flags and `PKTINFO` are `Unsupported` on illumos, where callers set the
native options
(`IP_PKTINFO`, `IPV6_RECVPKTINFO`, `IP_RECVTTL`, `IP_RECVTOS`,
`IPV6_RECVHOPLIMIT`, `IPV6_RECVTCLASS`, `SO_TIMESTAMP`) themselves; the
fields decode the same way.

| Flag | Field | Linux | FreeBSD, macOS | NetBSD, OpenBSD | Windows |
|---|---|---|---|---|---|
| `SocketFlags::RX_TIMESTAMP` | `timestamp` | `SO_TIMESTAMPNS`, nanoseconds | `SO_TIMESTAMP`, microseconds | same as FreeBSD | `Unsupported` |
| `SocketFlags::RECV_HOP_LIMIT` | `hop_limit` | `IP_RECVTTL`, `IPV6_RECVHOPLIMIT` | same | same | `IP_HOPLIMIT`, `IPV6_HOPLIMIT` |
| `SocketFlags::RECV_TRAFFIC_CLASS` | `traffic_class` | `IP_RECVTOS`, `IPV6_RECVTCLASS` | same | IPv6 only; IPv4 is `Unsupported` | `IP_RECVTOS`, `IPV6_RECVTCLASS` |

The timestamp is the kernel's software receive time since the Unix epoch
on the realtime clock. A caller that sets the native option itself gets
the same field. A truncated record leaves its field `None`. A time before
the epoch, a fraction of a second or more, or a hop limit or traffic
class above 255 makes the control `Malformed`. Windows timestamp
support remains planned. `SIO_TIMESTAMPING` delivers QPC or NIC-clock
counters, which need a clock-aware representation and a capable adapter.
See [quirks](quirks.md#socket-families-and-privileges).

On Linux, a socket set up with `LinuxFlags::TX_TIMESTAMP` queues one
software transmit timestamp per send on its error queue (`SO_TIMESTAMPING`
with `SOF_TIMESTAMPING_TX_SOFTWARE`, `OPT_ID` and `OPT_TSONLY`).
`RecvMsg` with `ReceiveControl::TransmitTimestamps` reads one entry
(`MSG_ERRQUEUE`) on io_uring or epoll: it waits until an entry is
queued, copies no payload, and reports `ReceivedMessage::transmit` (the
send counter from 0 and the stage, `Sent` for these flags) beside the
time in `timestamp`. An entry that is no timestamp report, such as an
ICMP error under `IP_RECVERR`, leaves `transmit` `None`; an unknown stage
makes the control `Malformed`. Other systems refuse the mode with
`Unsupported` before receipt. Hardware timestamps (`SOF_TIMESTAMPING_RAW_HARDWARE`
with `SIOCSHWTSTAMP`) are planned and need a NIC with a hardware clock.

`SendMsgZeroCopy` uses Linux io_uring's `SENDMSG_ZC` opcode and returns
the payload segments after the release notification. The kernel can
copy internally. Backends without this opcode or a timed ring wait
refuse the operation intact unless `Quirks::COPY_ZERO_COPY_SEND` permits
an ordinary `SendMsg`.

## 1. Socket families by operating system

| OS | Supported socket families (`AF_*`) | Raw Layer-2 sockets | CAN sockets | Notes |
|---|---|---|---|---|
| **Linux** | `AF_INET`, `AF_INET6`, `AF_UNIX`, `AF_PACKET`, `AF_NETLINK`, `AF_CAN` (SocketCAN: raw/FD/XL, ISO-TP, J1939), `AF_BLUETOOTH`, `AF_XDP`, `AF_VSOCK`, `AF_IEEE802154`, `AF_TIPC`, `AF_ALG` | `AF_PACKET`, `AF_XDP` | `AF_CAN` | First-class kernel socket families for IPC, L2/packet, CAN, kernel netlink, wireless, VM, cluster and crypto |
| **macOS** | `AF_INET`, `AF_INET6`, `AF_UNIX`, `AF_ROUTE`, `AF_SYSTEM`, `AF_NDRV`, `AF_VSOCK` | `AF_NDRV` | None | Raw Layer-2 beyond `AF_NDRV` uses `/dev/bpf*` character devices, which are not sockets |
| **Windows** | `AF_INET`, `AF_INET6`, `AF_UNIX` (`SOCK_STREAM` only), `AF_BTH` (RFCOMM only), `AF_HYPERV` | None | None | Winsock `SOCKET` descriptors close with `closesocket` (not `CloseHandle`); `AF_UNIX` lacks `SOCK_DGRAM` and `SOCK_SEQPACKET`; L2CAP is absent |
| **FreeBSD** | `AF_INET`, `AF_INET6`, `AF_UNIX`, `AF_ROUTE`, `AF_BLUETOOTH`, `AF_HYPERV` (Hyper-V guest) | None | None in mainline | No `AF_VSOCK` in FreeBSD 15.2; raw Layer-2 uses `/dev/bpf*` and `Netmap` character devices, which are not sockets |
| **OpenBSD** | `AF_INET`, `AF_INET6`, `AF_UNIX`, `AF_ROUTE` | None | None | Raw Layer-2 uses `/dev/bpf*` character devices, which are not sockets |
| **NetBSD** | `AF_INET`, `AF_INET6`, `AF_UNIX`, `AF_ROUTE`, `AF_BLUETOOTH`, `AF_CAN` (limited / experimental) | None | `AF_CAN` (limited) | Raw Layer-2 uses `/dev/bpf*` character devices, which are not sockets |
| **DragonFlyBSD** | `AF_INET`, `AF_INET6`, `AF_UNIX`, `AF_ROUTE`, `AF_BLUETOOTH` | None | None | Raw Layer-2 uses `/dev/bpf*` character devices, which are not sockets |
| **Solaris** | `AF_INET`, `AF_INET6`, `AF_UNIX`, `AF_ROUTE` | None | None | Raw Layer-2 uses STREAMS `DLPI` (`/dev/net/*`), which are not sockets |
| **illumos** | `AF_INET`, `AF_INET6`, `AF_UNIX`, `AF_ROUTE` | None | None | Raw Layer-2 uses STREAMS `DLPI` (`/dev/net/*`), which are not sockets |

## 2. Architectural summary

- **Linux:** treats IPC, raw Layer-2 (`AF_PACKET`, `AF_XDP`), kernel
  control (`AF_NETLINK`), CAN (`AF_CAN`), wireless (`AF_BLUETOOTH`,
  `AF_IEEE802154`), VM (`AF_VSOCK`), cluster (`AF_TIPC`) and kernel crypto
  (`AF_ALG`) as first-class families in the socket stack.
- **BSDs and macOS:** keep IP, IPC (`AF_UNIX`) and routing (`AF_ROUTE`)
  in `socket(2)`, with per-system additions (`AF_BLUETOOTH` on
  FreeBSD/NetBSD/DragonFlyBSD; `AF_VSOCK` on macOS; `AF_HYPERV` on
  FreeBSD Hyper-V guests; limited `AF_CAN` on NetBSD; `AF_SYSTEM` and
  `AF_NDRV` on macOS), while raw Layer-2 otherwise sits on character
  devices (`/dev/bpf*`, FreeBSD `Netmap`).
- **Windows and Solaris/illumos:** restrict `socket()` mostly to IP and
  local IPC (plus `AF_BTH`/`AF_HYPERV` on Windows and `AF_ROUTE` on
  Solaris/illumos; Windows `AF_UNIX` is stream-only), with no raw Layer-2
  or CAN socket families.

## 3. Socket types (`SOCK_*`)

| Type | Semantics | Families where used | `ResourceKind` | Notes |
|---|---|---|---|---|
| `Stream` (`SOCK_STREAM`) | Connection-oriented, reliable byte stream | `AF_INET`/`AF_INET6` (TCP), `AF_UNIX`, `AF_VSOCK`, `AF_HYPERV`, `AF_BLUETOOTH`/`AF_BTH` (RFCOMM), `AF_TIPC` | `Sequential` (or `Listener` once listening) | Ordered stream without message boundaries |
| `Datagram` (`SOCK_DGRAM`) | Connectionless messages keeping boundaries | `AF_INET`/`AF_INET6` (UDP), `AF_UNIX` (Unix only), `AF_PACKET` (cooked L2), `AF_NETLINK`, `AF_CAN` (ISO-TP/J1939 where applicable), `AF_IEEE802154`, `AF_TIPC` | `Datagram` | Windows `AF_UNIX` refuses `SOCK_DGRAM` (`Unsupported`); Bluetooth datagram sockets are not exposed |
| `SeqPacket` (`SOCK_SEQPACKET`) | Connection-oriented messages keeping boundaries | `AF_UNIX` (Unix only), `AF_INET`/`AF_INET6` (SCTP), `AF_VSOCK`, `AF_BLUETOOTH` (L2CAP), `AF_TIPC`, `AF_ALG` (operation sockets) | `Datagram` (or `Listener` once listening) | Preserves record boundaries across `Accept`/`Connect` |
| `Raw` (`SOCK_RAW`) | Uncooked network, link or bus frames | `AF_INET`/`AF_INET6`, `AF_PACKET` (raw L2), `AF_CAN` (`CAN_RAW`), `AF_NETLINK`, `AF_ROUTE`, `AF_NDRV`, `AF_XDP`, `AF_IEEE802154` | `Datagram` | Typically needs OS privilege (`CAP_NET_RAW`, root, `Administrator`), else `PermissionDenied` (`NoEffect`) |
| `Rdm` (`SOCK_RDM`) | Reliably delivered connectionless messages | `AF_TIPC` (Linux) | `Datagram` | `Unsupported` where absent |

## Remaining system socket families

Use `SyscallOp::Socket` without fused setup for the following typed
`SocketDomain` values. Creation may load a module, so these requests
decline Inline. The kernel reports missing protocols and privileges.
Creation alone does not attach an interface, subscribe to an event or
connect a controller.

| Target | Domain | Accepted `SocketType` |
|---|---|---|
| macOS | `KernelEvent`, `Ndrv` | `Raw` |
| macOS | `KernelControl` | `Datagram`, `Stream` |
| Linux | `Tipc` | `Datagram`, `Rdm`, `SeqPacket`, `Stream` |
| Linux | `Ieee802154` | `Raw`, `Datagram` |

On macOS, use `net::system::EventFilter::install` before registration.
Read back the effective filter from its result. Decode only complete
messages with `KernelEvent::decode`. Use `control_id` for name lookup
without attaching the controller. These setup calls are synchronous.
Pass `SystemAddress::control(id, unit)` to `Connect` after lookup.
Unit zero requests automatic selection. Controller callbacks stay off the
readiness primary. For Ethernet II, `net::system::open_ndrv` binds a fresh
socket and installs one filter during synchronous setup. The caller owns
the returned descriptor. Last close releases the attachment, including on
setup failure. Use `SystemAddress::ndrv` for a bare bind.

On Linux, `SystemAddress::service`, `service_range` and `tipc_socket` encode
TIPC names, publications and resolved peers. Use `TipcScope` to choose node
or cluster visibility. Service types below 64 are reserved.
`radio_short` and `radio_extended` pair a PAN with a short or extended
IEEE 802.15.4 address. Configure the interface separately. These addresses
support bind and connect input. Linux has no name readback for radio sockets;
`quic::RadioLink` [opens one and checks each frame's source](quic.md#ieee-802154).
`local_address` and `peer_address` report a TIPC socket's port and node as
`SocketName::Tipc`, never a bound service name. A connected `Datagram` or `Rdm`
socket reports no peer. An engine receive names no source for this family:
`quic::recv_tipc` does, and [`Local::tipc`](quic.md#tipc) pins a peer.
AF_ALG has no creation route.

| Family | Use and native contract | Implementation boundary |
|---|---|---|
| Apple `AF_SYSTEM`, `SYSPROTO_EVENT` | Kernel notifications; raw socket, `kev_request` filter and length-prefixed `kern_event_msg`. | Receive-only event interface with explicit filter, truncation detection and kqueue cancellation. The initial filter accepts no events. |
| Apple `AF_SYSTEM`, `SYSPROTO_CONTROL` | Named kernel control, including virtual tunnel interfaces; datagram or stream depending on controller. | Resolve name with `CTLIOCGINFO`; typed `sockaddr_ctl` and controller-specific commands. Controller-specific commands require separate privilege checks. |
| Apple `AF_NDRV` | Raw link-layer access; interface name, protocol demultiplexing and privileged attachment. | Explicit attachment and release, bounded frames, typed `NDRV_SETDMXSPEC`; verify on an isolated interface. |
| Linux `AF_TIPC` | Cluster services and topology subscriptions; stream, datagram, sequenced packet and reliable datagram (`SOCK_RDM`). | Distinct service, service range and socket identities; preserve scope, message boundaries and reliable-datagram semantics. |
| Linux `AF_IEEE802154` | Low-rate wireless MAC; datagram/raw endpoint addressing and interface configuration through Netlink. | Validate PAN and short/extended addresses, separate raw privilege and configuration, test simulator and hardware. |
| Linux `AF_ALG` | Explicit legacy kernel crypto compatibility; parent algorithm socket and accepted operation sockets. | Linux [documents deprecation and restrictions](https://docs.kernel.org/admin-guide/sysctl/crypto.html#af-alg-restrict). Prefer `charon::crypto` for portable crypto. Any named kernel route needs an explicit compatibility requirement, algorithm policy, key lifetime and operation-socket isolation. |

On Darwin 27.3.0 arm64, unprivileged probes opened raw kernel-event sockets
and stream/datagram control sockets. Event datagram creation returned
`EPROTOTYPE`; the network-event filter round-tripped. A control lookup for
`com.apple.net.utun_control` succeeded; an unknown name returned `ENOENT`.
Raw `AF_NDRV` returned `EPERM`. The control fixture accepts attachment followed by close or explicit permission refusal.
On Linux 6.8.0-155-generic arm64, TIPC and IEEE 802.15.4 initially returned
`EAFNOSUPPORT`. Loading `tipc` and `ieee802154_socket` enabled TIPC RDM
loopback and radio datagram creation. Two simulated radios exchanged datagrams in both directions.
AF_ALG SHA-256 over an accepted operation socket
matched userspace SHA-256. These probes establish availability only.
See [native verification](native-kernel-verification.md) for positive fixtures.

Primary references: [Apple system socket API](https://developer.apple.com/library/archive/documentation/Darwin/Conceptual/NKEConceptual/control/control.html),
[XNU NDRV header](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/net/ndrv.h),
[Linux TIPC](https://docs.kernel.org/networking/tipc.html),
[Linux IEEE 802.15.4](https://docs.kernel.org/networking/ieee802154.html),
[Linux AF_ALG](https://docs.kernel.org/crypto/userspace-if.html).

## 4. Three-tier design and operations in charon

- **Three-tier `cfg` gating:**
  - **Tier 1 (both Unix and Windows):** `AF_INET`, `AF_INET6`, `AF_UNIX`
    (`SOCK_STREAM` only on Windows; `SOCK_DGRAM`/`SOCK_SEQPACKET` report
    `Unsupported` there).
  - **Tier 2 (`cfg(unix)` / `cfg(windows)`):** on Unix, `AF_ROUTE`,
    `AF_CAN` (Linux + limited NetBSD), and `AF_BLUETOOTH` (Linux,
    FreeBSD, NetBSD, DragonFlyBSD), returning `Unsupported` at submit on
    Unix systems that lack the family; on Windows, `AF_BTH` and
    `AF_HYPERV`. `AF_VSOCK` uses `#[cfg(any(target_os = "linux", target_vendor = "apple"))]`
    with `SocketDomain::Vsock` and `VsockAddress` (CID and port).
    `AF_HYPERV` uses `#[cfg(any(windows, target_os = "freebsd"))]` with
    `SocketDomain::HyperV` and `HyperVAddress`: a partition and service
    GUID on Windows, a port on FreeBSD. Bluetooth
    has a typed address wrapper; Windows currently supports only RFCOMM,
    while L2CAP is absent.
  - **Tier 3 (`cfg(target_os = ..)` / `cfg(target_vendor = "apple")`):**
    Linux-only `AF_PACKET`, `AF_XDP`, `AF_NETLINK`, `AF_IEEE802154`,
    `AF_TIPC`, `AF_ALG`, and Linux-specific `AF_CAN` protocols
    (`CAN_RAW`, `CAN_ISOTP`, `CAN_J1939`); Apple-only `AF_SYSTEM` and
    `AF_NDRV`. Naming a system-only family on another target fails to
    compile (`AGENTS.md` §1).
- **Runtime `(Family, Type, Protocol, Address)` pairing:** socket
  creation, `Bind` and `Connect` select typed protocol and address values.
  `socket_parts` refuses unsupported family/type pairs before the system
  call; Bluetooth requires RFCOMM with `Stream` or L2CAP with `SeqPacket`,
  and mismatched address families are rejected by the kernel. The sealed
  `net::family::Has` states the same pairs for the compiler. It is stricter for
  IP, Unix-domain and VM sockets, where the run-time check leaves the type to the
  kernel: it leaves out raw IP sockets and types that a system lacks
  (`a_pair_compiles_only_if_a_submission_takes_it`).
- **Operations and backend boundaries:**
  - `Socket`, `Bind`, `Listen`, `Accept`, `Connect`, `Shutdown`, `Send`,
    `Recv`, `SendZeroCopy` (returns `Unsupported` on families without
    kernel `SEND_ZC` support, such as `AF_UNIX`, `AF_CAN`, `AF_NETLINK`,
    `AF_ALG`; `Quirks::COPY_ZERO_COPY_SEND` permits an ordinary send).
    Bounded record iterators and reply trackers (`NetlinkRecords` /
    `NetlinkReplyTracker`, `RouteRecords` / `RouteReplyTracker`) decode
    kernel bytes as integers, distinguish solicited replies from
    concurrent notifications, and cap record counts (`LimitReached`).
    Linux `NLMSG_ERROR` accepts zero for an ACK and errno magnitudes
    up to 4095 (`MAX_ERRNO`). Larger values return `MalformedErrorPayload`.
  - IOCP carries addressed datagrams through `WSASendMsg` and
    `WSARecvMsg`. `Engine::local_address` and `Engine::peer_address`
    read either end of a socket, an accepted one included. RIO carries
    them through `RIOSendEx` and `RIOReceiveEx`. Planned: typed control
    messages for `SIO_TIMESTAMPING`. Descriptor
    rights travel only through `SendHandles` and `RecvHandles`.
  - `Bind` and `Listen` run `Inline`, or on io_uring from Linux 6.11
    where `Inline` is off, only where provably O(1) and
    non-blocking (`AF_INET`/`AF_INET6`, `AF_UNIX` abstract names and
    listen); `AF_UNIX` filesystem paths bind on `BlockingPool`, which
    creates the socket file as `mknod` would. Other families (`AF_XDP`
    NIC queue attach, `AF_ALG` kernel module loads, `AF_PACKET`,
    `AF_CAN`, `AF_NETLINK`, etc.) decline `Inline` under P6
    (`AGENTS.md` §8). Transfers and connects never run on
    `BlockingPool` without `Quirks::POOL_MAY_WAIT` (`AGENTS.md` §11).
  - Packet rings (`XdpSocket`, `PacketReceiveRing`, `PacketTransmitRing`)
    work outside the engine. Each lends its frames through borrows, and the
    kernel gets a frame back only when the borrow ends.
- **Registration and non-emulation boundary (P10):**
  - `ResourceKind` classifies `Stream` sockets as `Sequential` (or
    `Listener` once listening), `Datagram`/`SeqPacket`/`Raw`/`Rdm`
    sockets as `Datagram` (or `Listener` for listening `SeqPacket`). On
    Windows `OwnedDescriptor` holds an `OwnedHandle` or an `OwnedSocket`,
    so a registered socket closes with `closesocket`. Windows registers
    IPv4 and IPv6 UDP and TCP sockets, `AF_UNIX` and Hyper-V streams.
    Other socket families are refused with `Unsupported`. Blocking-mode
    tracking (`docs/quirks.md`, Q8) applies across all socket families.
  - Non-socket interfaces for raw Layer-2 (`/dev/bpf*` on BSDs/macOS,
    `Netmap` on FreeBSD, STREAMS `DLPI` on Solaris/illumos) are never
    emulated as `AF_PACKET`, `AF_XDP` or `AF_CAN` sockets (`AGENTS.md`
    §8, promise P10): absent socket families are compile-gated or report
    `Unsupported`.

## 5. Cross-process handle, descriptor and buffer transfer (`SendHandles`, `RecvHandles`)

On Linux io_uring and epoll, BSD kqueue (FreeBSD, NetBSD, OpenBSD and DragonFly)
and macOS kqueue (deployment target 11 or newer), `SendHandles` sends one caller-supplied marker byte and
copies of up to `MAX_HANDLES` descriptors over a connected Unix stream
or datagram socket. Under `HandleTransfer::Copy` the engine keeps the
originals open and returns them on every terminal outcome. Under
`HandleTransfer::MoveOnSuccess` a completed send closes them and returns
an empty list; rejection, failure and cancellation return them
unchanged. Windows behaves the same: an uncertain partial frame is a
failure, so the originals come back.
`RecvHandles` consumes one marker byte on Linux io_uring and epoll and
BSD kqueue (FreeBSD, NetBSD, OpenBSD and DragonFly), and uses `MSG_CMSG_CLOEXEC` to adopt descriptors atomically.
macOS kqueue (deployment target 11 or newer) refuses reception before
reading unless `Quirks::RECV_HANDLES_LATE_CLOEXEC` (Q13) accepts marking
each descriptor close-on-exec after `recvmsg`; a failed mark truncates
the receipt. Event ports, `/dev/poll` and `poll` take both operations too.
illumos adopts atomically, and Solaris needs Q13.
`HandleBuf::take` returns the receipt. A truncated message reports the
marker if present and closes all descriptors delivered with it. An
empty datagram or end of stream returns `NoMarker` and keeps no
descriptors.
Messages of a stream peer that has closed still arrive, and then the end.
`Engine::duplicate` copies a registered descriptor for a send.

On Windows, IOCP sends ordinary handles as non-inheritable copies into
a retained peer process. The caller keeps a handle to the intended
process while establishing the connection, with `PROCESS_DUP_HANDLE`
and query access. The caller keeps each direction of the
registered `AF_UNIX` stream exclusively framed. `WinHandleReceive::new`
is unsafe because the peer controls the values in the frame. It binds
the ownership vouch to the selected transport. A zero-byte failure
rolls back ordinary copies the peer never saw. Treat an uncertain
partial frame as a failed session and close the transport.

Socket sources require `Quirks::WINDOWS_SOCKET_TRANSFER_MAY_LEAK`
(Q14) on both engines and a `WinHandleReceive::with_sockets` vouch.
The sender uses `WSADuplicateSocketW`, and the receiver adopts the
provider record with `WSASocketW` and clears inheritance. The copy
can be inherited before that clear or stay open in the receiver
process after an interrupted transfer.

- **Why dedicated `SyscallOpKind`s (`SendHandles`, `RecvHandles`):**
  - Distinct from `Transfer` (intra-process byte movement),
    `parcel::Descriptor` / `parcel::Operation` (intra-process
    engine-to-engine handoff inside one process), and raw
    `SendMsg`/`RecvMsg` control bytes.
  - Gives the router one explicit pair of kinds for cross-OS lowering
    (Unix `AF_UNIX` `SCM_RIGHTS` vs Windows
    `WSADuplicateSocketW`/`DuplicateHandle`), engine-owned slot retention
    of sent descriptors and control headers until terminal completion,
    atomic adoption of received `OwnedDescriptor`s into a reusable
    preallocated `HandleBuf`, `HandleSource`-typed buffer sharing, and
    explicit routing, coverage and quirk classification.

| OS | Transport & mechanism | Async path | Close-on-exec & truncation | Cross-process buffer backing (`HandleSource`) | Tier 3 / OS limits & quirks |
|---|---|---|---|---|---|
| **Linux** | `AF_UNIX` (`SOCK_STREAM`, `SOCK_DGRAM`, `SOCK_SEQPACKET`) `sendmsg`/`recvmsg` with `SCM_RIGHTS` | io_uring `SENDMSG`/`RECVMSG`; epoll with non-blocking `sendmsg`/`recvmsg` | Atomic `MSG_CMSG_CLOEXEC` | `memfd_create` (with optional seals), `dma-buf`, `shm_open`/tmpfs | Tier 3 pull: `pidfd_getfd(2)` (`PTRACE_MODE_ATTACH_REALCREDS`); `SCM_MAX_FD` (253) per message; ≥1 payload byte on `SOCK_STREAM`; `io_uring` fd/GC restrictions; `IORING_OP_SENDMSG_ZC` does not carry `SCM_RIGHTS` |
| **FreeBSD** | `AF_UNIX` `SCM_RIGHTS` | `kqueue` + non-blocking `sendmsg`/`recvmsg` | Atomic `MSG_CMSG_CLOEXEC` | `shm_open(SHM_ANON)`, `memfd_create`, regular files | Capsicum capability rights travel with the passed fd |
| **OpenBSD** | `AF_UNIX` `SCM_RIGHTS` | `kqueue` + non-blocking `sendmsg`/`recvmsg` | Atomic `MSG_CMSG_CLOEXEC` (also `MSG_CMSG_CLOFORK`) | `shm_mkstemp`, regular files | Same `AF_UNIX` payload and `SCM_MAX_FD` bounds |
| **NetBSD** | `AF_UNIX` `SCM_RIGHTS` | `kqueue` + non-blocking `sendmsg`/`recvmsg` | Atomic `MSG_CMSG_CLOEXEC` | `shm_open`, regular files | Same `AF_UNIX` payload and `SCM_MAX_FD` bounds |
| **DragonFlyBSD** | `AF_UNIX` `SCM_RIGHTS` | `kqueue` + non-blocking `sendmsg`/`recvmsg` | Atomic `MSG_CMSG_CLOEXEC` | `shm_open`, regular files | Same `AF_UNIX` payload and `SCM_MAX_FD` bounds |
| **macOS** | `AF_UNIX` `SCM_RIGHTS` | `kqueue` send; receive refused unless Q13 is set | **No `MSG_CMSG_CLOEXEC`** (post-`recvmsg` `fcntl(FD_CLOEXEC)` races concurrent `fork`+`exec`; accepted by `Quirks::RECV_HANDLES_LATE_CLOEXEC`); XNU `msg_control` truncation can leak excess fds into the receiver's fd table (same opt-in) | `shm_open`, regular files | Tier 3 native IPC: Mach port rights and out-of-line memory descriptors (`MACH_MSG_OOL_DESCRIPTOR`) |
| **Windows** | Connected `AF_UNIX` stream with a bounded frame; `DuplicateHandle` and Q14 `WSADuplicateSocketW` | IOCP on registered overlapped streams | Ordinary copies are non-inheritable; socket copies are marked after receipt. Adoption requires a T2 vouch | `send_handle_range_to_process` prepares a file or section handle with a checked caller-framed extent | Detach source handles and sockets from their completion port before transferring them |
| **Solaris & illumos** | `AF_UNIX` `SCM_RIGHTS` | Event ports, `/dev/poll` or `poll` with non-blocking `sendmsg`/`recvmsg` | illumos: atomic `MSG_CMSG_CLOEXEC`, checked when the engine starts. Solaris and older illumos: receive refused unless Q13 is set | `shm_open`, regular files | Same `AF_UNIX` payload bounds |

- **Buffer and ownership contract:**
  - Plain `Heap`, anonymous `SlabSlice` and `VmSlice<ReadWrite>` buffers
    have no OS object handle and travel only by copying bytes inside the
    IPC payload. On Unix, `SyscallOp::send_handle_range` prepares one
    descriptor message from a borrowed `HandleSource`. It duplicates the
    descriptor, leaves the source open and returns `(offset, len)` as two
    `u64` values for caller framing. Windows uses
    `SyscallOp::send_handle_range_to_process` with the explicit process
    handle. The peer must validate the extent before mapping.
  - On UDP `RecvMsg` control truncation (`MSG_CTRUNC`), Linux shortens
    `cmsg_len` to the bytes written while Darwin keeps the full length (which
    can exceed `msg_controllen`), and Windows `WSARecvMsg` completes with
    `ERROR_MORE_DATA` while reporting the required control size; Charon
    always bounds decoding by the supplied control capacity, publishes packet
    info only from complete records, and preserves the copied payload with
    independent payload/control truncation flags.
  - On Windows `SendHandles`/`RecvHandles`, the sender verifies the peer PID
    via `SIO_AF_UNIX_GETPEERPID` (zero-initialized `ULONG` output) before
    duplicating, and refuses handles still associated with an IOCP (detach
    first via `Engine::detach`, since a receiver's `CreateIoCompletionPort`
    fails with `ERROR_INVALID_PARAMETER` on an already-associated handle).
  - `RecvHandles` places adopted `OwnedDescriptor`s into a reusable,
    preallocated `HandleBuf` (sized like `AddrBuf`, with no per-operation
    heap allocation). To view a received memory handle's bytes, the
    receiver maps it via `MemMap` into a `KernelOnly` reservation
    (Native), a write+shrink-sealed `ReadOnly` reservation (Native), or via `vm::Vouch` (T2 `unsafe`) — never
    exposing peer-writable memory as `CpuAccessible` or `CpuWritable`
    through safe APIs (`AGENTS.md` §8, promise P1).
  - Sent descriptors and the `msghdr`/`msg_control` backing stay
    owned/retained inside the operation's engine slot until terminal
    completion. Fixed-file indices (`IOSQE_FIXED_FILE`) apply only to
    the transport socket descriptor, never inside an `SCM_RIGHTS`
    payload.
