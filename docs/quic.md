# TCP, UDP and QUIC protocol dispatch

TCP stream and UDP datagram requests lower through `NetOp` to the same
engine operations used for immediate submissions and graph nodes. See
[socket I/O](sockets.md) for descriptor, completion and segmentation
contracts.

## QUIC adapter

The optional `quic` feature drives a `quinn-proto` endpoint over Charon
UDP operations and timers. It is off by default. The application
registers a UDP socket and drives the endpoint on the engine thread.

### Other carriers

`quic::Carrier<P>` runs the same protocol and TLS state over one fixed
bidirectional peer. It leaves I/O and scheduling to the caller. Use
`Endpoint` for standard UDP interoperation. Both ends of a non-IP path
must agree on encapsulation. [RFC 9000 §14](https://www.rfc-editor.org/rfc/rfc9000.html#section-14)
requires a path supporting at least 1200 bytes. This profile fixes the
packet limit at 1200 and disables migration, segmentation and MTU discovery.

1. Bind a new carrier to a connected channel or a validated peer and
   incarnation. Limit the number of carriers before allocating them.
   Never reuse a carrier for a replacement path. Use fresh server settings
   with unique ownership of the transport configuration. Use the certificate
   identity for `connect`. The protocol's random IPv6 address is an internal
   token. Only `peer()` identifies the actual route.
2. Call `poll(now)` until empty. Send each returned packet to that peer,
   then call `advance()`. On backpressure retain the packet. For async I/O,
   copy into owned storage before advancing and retain it until completion.
   Schedule the next poll at `deadline()` and after each application action.
3. Feed one intact packet at a time into `receive` for connected channels or
   `receive_from` for addressed channels. Read into at least
   1201 bytes or check truncation metadata. On Busy, keep the input and
   drain output before retrying. Poll application events via `connection`.
4. Call `close_all`, continue driving timers and output, then use
   `take_drained`. The caller cancels and reaps any outstanding carrier I/O.

| Channel | Adapter contract |
|---|---|
| Connected Unix datagram | One packet per record. Verify payload capacity and source. |
| Pipes | One ordered channel per direction. Write `Frame::new(packet).as_bytes()` completely. Retain the unread suffix across `Frame::decode` calls. Close on malformed length or truncated EOF. |
| Raw Ethernet | One packet per frame through a [packet device](#ethernet). Other devices use `EthernetLink::encode` and `decode`. |
| InfiniBand UD | Supply queue pair and address handle, verify completion status and source, remove transport headers before delivery. |

The caller supplies device setup and demultiplexing. The generic API does
not configure radios or open raw interfaces or verbs queues. Links whose frames hold
fewer than 1200 bytes use [segmented records](#segmented-records). A byte
stream with arbitrary byte loss needs resynchronization outside the
ordered pipe codec.

### VM sockets

**vsock.** On Linux and macOS, pass a connected descriptor and a carrier keyed by
`VsockAddress` to `Local::vsock`. It checks the peer CID and port and uses
two-byte framing for streams or record boundaries for sequenced packets.
Provider support depends on the guest and host. Datagrams are refused.

**Hyper-V.** On Windows and FreeBSD, pass a connected descriptor and a
carrier keyed by `HyperVAddress` to `Local::hyperv`. It checks the peer and
uses two-byte framing. IOCP connects only a registered socket: connect,
`unregister` it, bind the carrier and register it again. On FreeBSD key an
accepted socket's carrier by `HyperVAddress::PORT_UNKNOWN`, which says only
that the peer runs on the host. TLS authenticates it.

Use the same socket for all I/O. On disconnect or guest restart, reap
pending I/O and discard the path. A reused CID and port, or a VM's GUID, do
not identify the previous guest. Establish a fresh authenticated connection.
A Linux host gets [no signal of a guest restart](quirks.md#socket-families-and-privileges)
until it writes, so set an idle timeout or a keep-alive in `TransportConfig`.

### Bluetooth

Pass a connected descriptor, a carrier keyed by `BluetoothAddress` and the
address of the local adapter. A socket with another adapter, device, channel
or PSM returns the carrier intact, and so do the wildcard adapter and a
socket that is not connected. Key an accepted socket's carrier by its
`peer_address`.

| Protocol | Constructor | Encapsulation |
|---|---|---|
| RFCOMM: Linux, FreeBSD, NetBSD, DragonFlyBSD, Windows | `Local::rfcomm` | Two-byte framing |
| L2CAP: the same except Windows | `Records::l2cap` | [Segmented records](#segmented-records), one per L2CAP record |

L2CAP starts at an MTU of 672 bytes, below one QUIC packet, and each direction
negotiates its own. `Records::l2cap` reads the outgoing MTU once and fits
each segment to it, up to 1200 bytes. Both ends always segment, whatever the
MTUs, so neither has to know the other's. Read into at least 1201 bytes.
Bluetooth Low Energy channels are refused.

Radio links are verified on Linux only. Elsewhere the constructors follow the
documented or published socket interfaces and refuse what they cannot check.

Pairing, encryption and discovery stay with the caller and the system's
Bluetooth service. TLS authenticates the peer, not its device address.

A lost link, a removed adapter or a revoked bond ends pending I/O with the
system's error. Reap it, discard the path and bind a new carrier to a new
socket. The other end may [notice nothing](quirks.md#socket-families-and-privileges),
so keep an idle timeout in `TransportConfig`.

### CAN

Linux carriers cross a CAN bus in five formats. Each needs two identifiers or
addresses reserved for one pair of nodes.

| Bus traffic | Carrier key | Constructor | Encapsulation |
|---|---|---|---|
| Classical, FD or XL frames | `CanLink::classic`, `fd` or `xl` | `Records::can` | [CAN fragments](#can-fragments), or one packet per XL frame |
| ISO-TP | The socket's own `CanAddress::iso_tp` name | `Local::iso_tp` | One packet per PDU |
| J1939 | The peer's `CanAddress::j1939` name | `Local::j1939` | One packet per message |

**Raw frames.** `CanLink` names the interface, both identifiers and the
format; the peer swaps the identifiers. `CanLink::open` returns a nonblocking
socket that receives only the peer's identifier, without error frames or its
own. It refuses with `Unsupported` a format the kernel lacks (XL needs
Linux 6.2) or the interface's MTU cannot hold. Write each frame `poll` returns
in one call and read into at least 2061 bytes. XL links also agree on a service
data unit type and an acceptance field. Frames with a virtual CAN network
identifier are refused.

Read promptly: a full packet is 300 classical frames, and a frame that finds
the receive queue full is lost without notice. `ENOBUFS` on a write means the
transmit queue is full: keep the frame and retry it.

**ISO-TP and J1939.** Bind the socket, and connect a J1939 one, through the
engine. The constructors refuse sockets in a one-way or broadcast mode. J1939
needs a peer-to-peer parameter group below `0xf000`; bind with that same group,
which the kernel does not report back. A PDU the peer does not take is
[one lost packet](quirks.md#socket-families-and-privileges), so keep the path.

An interface that goes down ends pending I/O with `ENETDOWN`. Reap it and
discard the path. A silent peer gives no signal, so keep an idle timeout in
`TransportConfig`. Identifiers prove nothing: any node can send with them, and
only TLS authenticates the peer. Such a node can still delay or deny traffic.

#### CAN fragments

Classical and FD payloads start with a four-byte header in network order: a
two-bit format version `1`, the low ten bits of the record ID, the record
length less one in eleven bits and the fragment index in nine. A classical
frame carries 4 packet bytes and an FD frame 60; all but a record's last
fragment are full. Padding an FD frame to a length controllers can send is
zero. Any other form is refused.

The receiver widens the ID to the first match from 63 before the highest one
delivered, so up to 959 consecutive lost records leave it in step. The
[segmented record](#segmented-records) bounds apply otherwise. Both ends must
use the same format.

NetBSD has raw classical sockets but no QUIC provider, so it has no carrier.

### IEEE 802.15.4

Where the nodes have a 6LoWPAN interface, use `Endpoint` over UDP on it: the
kernel compresses and fragments the IPv6 packets. Between nodes that share only
the MAC layer, Linux carries [segmented records](#segmented-records) in data
frames.

1. Configure the interface's channel, PAN and address, then bring it up.
2. Name both ends with `SystemAddress::radio_short` or `radio_extended` and
   give them to `RadioLink::new`. The peer swaps the two addresses and keeps
   the form of each. Broadcast, unassigned, group and equal addresses are
   refused.
3. Key a carrier by the link, wrap it with `Records::radio` and open the
   socket with `RadioLink::open`.
4. Write each segment `poll` returns in one call, through the engine if you
   like. Wait for the socket to become readable, then pass each frame
   `RadioLink::recv` returns to `receive`.

`recv` is needed because a connected socket still receives
[every node's frames](quirks.md#socket-families-and-privileges). An engine
receive reports no source for this family. `recv` refuses another source, a
missing one and a truncated frame with `InvalidInput`. Read on after it.

| Addresses in one PAN | Frame payload | Packet bytes | Frames for 1200 bytes |
|---|---|---|---|
| Short and short | 116 | 100 | 12 |
| Short and extended | 110 | 94 | 13 |
| Extended and extended | 104 | 88 | 14 |

Two PANs cost two more bytes in each frame. Link-layer security takes more, and
a full segment then fails with `EMSGSIZE`: use `Records::new` with a smaller
frame. It counts whole record IDs, so use it only with a security level that
authenticates frames: otherwise one forged record can end the path. A full packet needs over 50 ms at 250 kbit/s, so allow several times
that as its lifetime.

Any node in range can send with the peer's address. Only TLS authenticates the
peer, and such a node can still delay or deny traffic. Only the low ten bits of
a record ID count here, widened as for [CAN fragments](#can-fragments), so a
forged record far ahead does not end the path. The socket cannot report a wrong
channel, a wrong PAN on an extended address or a lost interface. Each looks like
a silent peer, so keep an idle timeout in `TransportConfig`.

### TIPC

Linux carriers cross a TIPC cluster, or one node, between two sockets. Each is
named by its port and node.

| Socket type | Encapsulation | Read with |
|---|---|---|
| `Stream` | Two-byte framing | The engine, as `LocalRead::Bytes` |
| `SeqPacket` | One packet per record | The engine or `recv_tipc`, as `LocalRead::End` |
| `Datagram`, `Rdm` | One packet per record | `recv_tipc`, as `LocalRead::End` |

1. Give each node its identity before opening sockets. It changes the address
   of every open one, and the path then refuses its own peer.
2. The server binds a service with `SystemAddress::service_range`. The client
   calls `resolve_tipc`, which waits up to its timeout and returns one server's
   socket. It blocks, so call it during setup. Topology events stay on a socket
   of its own.
3. Connect a `Stream` or `SeqPacket` socket to that address, not to the service:
   it could reach another server. After `EINTR`, connect again: the attempt
   [goes on](quirks.md#socket-families-and-privileges). The server keys its carrier by the accepted
   socket's `peer_address`, or by the source of the first packet from
   `recv_tipc`.
4. Pass the carrier and socket to `Local::tipc`. It connects a `Datagram` or
   `Rdm` socket to the peer. It returns the carrier intact for a service name,
   the socket's own address or another peer.
5. Pass the source from `recv_tipc` to `receive_from`, which refuses any other
   socket's packets. Connecting a `Datagram` or `Rdm` socket
   [does not filter them](quirks.md#socket-families-and-privileges).

| `TipcRead` | Meaning |
|---|---|
| `Packet(len)` | A packet from the source |
| `Lost` | The source's receive queue was full. QUIC sends the contents again |
| `Gone` | The source's socket or node no longer exists. Drop the path |

`EHOSTUNREACH` on a send means that no link reaches the node. The same path
works again if one returns. When a server is gone, resolve the service again and
start a new carrier: a connection does not move to another server. A silent peer
gives no signal, so keep an idle timeout in `TransportConfig`. A TIPC address
proves nothing about its owner, and only TLS authenticates the peer. Messages
and events of communication groups are refused.

### Netlink

`Netlink` carries packets between two processes in one network namespace, over
`NETLINK_USERSOCK` unicast and without privileges. Reserve a port for each end.

1. Open each end with `Netlink::open(local, peer)`, both before the first send,
   and key a carrier by its `peer()`. Wrap the carrier with `Local::new` and
   `LocalMode::Record`.
2. Send what `poll` returns with `Netlink::send` and report the full length to
   `written` on success. `WouldBlock` means the peer's queue is full. The socket
   [stays writable](quirks.md#socket-families-and-privileges), so retry on a
   timer.
3. Wait for readable readiness through `AsFd`, then pass what `Netlink::recv`
   returns to `receive_from` with `LocalRead::End`.

Each message is one `nlmsghdr` and one packet, padded with zeros to four bytes.
The type is `0x4301`, the flags are zero and the port is the sender's. The
sequence number names the sender's socket: the low half of its `SO_COOKIE`.
Messages of another form, batches, multicast and other sources are refused with
`InvalidInput`. Read on after one.

Drop the path when `send` reports `ConnectionRefused`, because the peer's socket
is gone or was never open, or `recv` reports `ConnectionReset`, because another
socket has its port. Later sends fail with `NotConnected`, even if the port is
in use again.
Until one of the two happens, the port's new owner can receive packets, which
only TLS protects.

### Ethernet

A packet device carries one QUIC packet in each Ethernet frame. Both ends must
agree on two hardware addresses and the VLAN. Any station on the link can send
with either address, so only TLS tells who the peer is.

| System | Device | `open` takes | Needs |
|---|---|---|---|
| Linux | `PacketSocket` (`AF_PACKET`) | An interface name | `CAP_NET_RAW` |
| Linux | `PacketRings` (`PACKET_MMAP`) | An interface name | `CAP_NET_RAW` |
| Linux | `Xdp` (`AF_XDP`) | An interface name, a queue and an `XdpMode` | `CAP_NET_RAW`, `CAP_NET_ADMIN`, `CAP_BPF` |
| macOS, FreeBSD, NetBSD, OpenBSD | `Bpf` | An interface name | Access to `/dev/bpf*` |
| macOS | `Ndrv` (`AF_NDRV`) | An interface name | Root |
| FreeBSD | `Netmap` | A netmap port, such as `ix0` or `vale0:1` | Access to `/dev/netmap` |

1. Name the link with `EthernetLink::new(local, peer, vlan)`. The peer swaps the
   two addresses. Give a VLAN only if frames carry its tag on this interface.
   A VLAN interface adds and removes the tag itself, so it needs none.
2. Open a device and key a carrier by its `link()`. Wrap the carrier with
   `Local::new` and `LocalMode::Record`.
3. Send what `poll` returns with `send`, and report the full length to `written`
   on success. On `WouldBlock` wait for writable readiness, or with `PacketRings`
   and `Xdp` retry on a timer. On `ENOBUFS` the interface's queue is full: retry on a timer.
4. Wait for readable readiness through `AsFd`. Then pass what `recv` returns to
   `receive_from` with `LocalRead::End`, until `recv` reports `WouldBlock`. A BPF
   read returns several frames, and those left over make nothing ready.

A frame has the two addresses, an optional IEEE 802.1Q tag, frame type `0x88b5`
(IEEE 802 Local Experimental Ethertype 1), the magic and version `0x4301`, a
16-bit packet length and the packet. Frames under 60 bytes are padded with zeros.
A receiver ignores the padding, whatever it holds. It refuses bytes after the
packet in a frame of more than 64 bytes, which needs no padding.

`recv` refuses frames of another form with `InvalidInput`. Read on after one.
Linux and BPF devices drop other stations and protocols, and the frames this end
sent, in the kernel. A netmap port and an `AF_XDP` queue have no filter, so those take
up ring space. NDRV filters by frame type only and takes no VLAN.

The devices do not change the interface. It must accept frames for the link's
local address. A full receive queue drops frames, which QUIC sends again. An
interface that goes down is an outage: Linux reports `ENETDOWN` once and resumes
when it is up. `ENXIO` on a send means it is gone: drop the path.

`PacketRings` and `PacketSocket` exchange the same frames. The rings share memory with
the kernel, so reading takes no system call per packet. The kernel hands over a block
of frames when it is full or a millisecond old, which adds to the round trip. A failed
send leaves no frame in the ring.

`Xdp` takes one queue of the interface for itself: the host gets none of the frames
that arrive there. It misses the peer's frames that arrive on another queue, so give
the interface one queue or steer the peer's frames to it. A VLAN tag that offload keeps
outside the frame does not reach the queue: turn VLAN offload off for a link with a
VLAN. After a failed send one packet can still go out later, which QUIC drops as a
duplicate.

`Netmap` takes its port for itself. On a network interface that cuts off the host
until the value is dropped. A VALE port affects nothing else.

Opening an interface without Ethernet frames fails with `Unsupported`. That
includes loopback and interfaces that only capture. Windows has no driver that
lets a program send frames. illumos takes the VLAN tag off before BPF sees a frame
and does not say so.

### Tunnels

A TUN or TAP device is the program's end of a virtual interface. What the program
writes arrives at the host as if from the network behind the interface. Use one
where a QUIC peer lives inside a program that has no sockets of its own, such as a
VPN or a virtual machine monitor. Otherwise use `Endpoint` over UDP, which the host
routes through any tunnel.

| Type | Carries | Systems | `open` takes |
|---|---|---|---|
| `Tunnel` | IP packets of a `RawIp` route | Linux, macOS, FreeBSD, NetBSD, OpenBSD | `tun0`, or `utun7` on macOS |
| `Tap` | Frames of an [`EthernetLink`](#ethernet) | Linux, FreeBSD, NetBSD, OpenBSD | `tap0` |

Any Linux interface name works. Opening one takes `CAP_NET_ADMIN` on Linux, root on
macOS and access to the device file on the BSDs, where the interface must exist.
Linux and macOS create a missing interface and remove it with the last descriptor.

1. Open the device. Then set the interface's address, MTU and routes, and bring it
   up. FreeBSD removes the addresses and takes the interface down when the device
   closes, so do this after every `open`.
2. Give the program an address behind the interface, not the interface's own. The
   peer is any address the host routes to and from the interface. Both ends use the
   raw IP carrier below, with protocol 253.
3. Key a carrier by `route()` or `link()` and wrap it with `Local::new` and
   `LocalMode::Record`. Drive it as [Ethernet](#ethernet) describes.

A tunnel's MTU must be at least `IpPacket::LIMIT`, or the host drops full packets
without telling the program. `RawIp::encode` forbids fragments. An MTU below 1280
also makes Linux remove the interface's IPv6 addresses.

`recv` refuses the host's other traffic, such as router solicitations, with
`InvalidInput`. Read on after one. While the interface is down, sends fail with
`EIO` on Linux and `EHOSTDOWN` on the BSDs. Once a Linux interface is deleted, both
directions fail with `EBADFD`: drop the path.

Windows needs a driver such as Wintun, which Charon does not load. OmniOS
names `/dev/tun` and `/dev/tap` but has no driver behind them.

### Message queues

Two processes of one system exchange packets over a pair of message queues, one
for each direction. No kind needs privileges. Wrap a carrier with `Local::new`
and `LocalMode::Record`. The channel is the route, so `()` can be the peer key.

| Type | Systems | Setup | Full after | Wait for input | Peer closed or killed |
|---|---|---|---|---|---|
| `PosixQueues` | Linux, FreeBSD with `mqueuefs` | One end `create`s a name, the other `open`s it | 8 packets | `receiver()`, and `sender()` for room | No sign |
| `SystemVQueues` | Linux, macOS, FreeBSD | One end `create`s two IDs, the other `open`s them | The system's `msgmnb`, 1 packet on macOS and FreeBSD by default | Timer | Close: `ConnectionReset`. Kill: no sign |
| `MachPorts` | macOS | Each end makes a `MachInbox` and `connect`s it to the other's send right | 5 packets | `receiver()` with `EVFILT_MACHPORT` | `ConnectionReset` on send |
| `Mailslots` | Windows | Each end `open`s its own name and the peer's | 16 packets | Timer | `ConnectionReset` on send |

1. Pass the name, IDs or send right to the one peer over a channel you trust.
   Other processes of the same user can open the first two kinds and take
   packets from them, and can add packets to a mailslot. Only TLS protects
   against that.
2. Send what `poll` returns with `send` and report the full length to `written`
   on success. On `WouldBlock` retry on a timer, or on `PosixQueues::sender()`.
   `Mailslots::send` reports `NotFound` until the peer has opened its slot.
3. Pass what `recv` returns to `receive_from` with `LocalRead::End`. After
   `InvalidInput` read on: the refused message is gone, with any port rights
   and memory it carried.
4. Drop the path on `ConnectionReset`. Later sends fail with `NotConnected`.
   Where nothing reports a dead peer, set an idle timeout in
   `TransportConfig`.

Opening checks that each queue takes 1200 bytes, whatever the
[system's limits](quirks.md#message-queues). It leaves nothing behind when it
fails. Dropping an end removes the names, IDs, ports and slots it is responsible
for: `PosixQueues` those it created, `SystemVQueues` both queues from either end.
After a crash, POSIX names and System V queues stay until `remove`.

There is no carrier over these channels:

- **Windows ALPC** has no documented interface.
- **Message-mode named pipes** need no pair. Use them with
  [`Local`](#local-sockets-and-pipes).
- **illumos STREAMS pipes, POSIX and System V queues** hold 1200-byte messages,
  but the `quic` feature has no illumos target.

### Shared memory

`SharedQueue` moves packets between two processes, or a guest and its host, without
a system call for each. The memory holds two bounded queues, one per direction. A
pair of doorbells wakes an end that sleeps.

| Memory | Systems | How the peer gets it |
|---|---|---|
| `SharedMemory` | Linux, macOS, FreeBSD, NetBSD, OpenBSD | Send its descriptor over a Unix socket. The peer calls `SharedMemory::from_fd`. |
| `MemorySection` | Windows | Duplicate its handle into the peer. The peer calls `MemorySection::from_handle`. Both call `map`. |
| Another `KernelSource` | Any | Memory both ends map with one coherent view, such as a region a hypervisor shares. |

1. Allocate `SharedQueue::size_for(slots)` bytes, for a power of two of slots in each
   direction. Call `create` before the peer gets the memory. The peer calls `join`.
2. Give each end a doorbell the other can ring: an `eventfd`, a pipe or a Windows
   event. A pipe or socket also tells when the peer dies, which the memory cannot.
3. Wrap the carrier with `Local::new` and `LocalMode::Record`. Send what `poll`
   returns with `send`, and report the full length to `written` on success. Pass what
   `recv` returns to `receive_from` with `LocalRead::End`.
4. Whenever either call returns `Wake::Needed`, ring the peer's doorbell.
5. Sleep only after `recv` reports `WouldBlock`, or after `send` does with packets left
   to send. That arms the end's own doorbell. A ring can come without a packet, so
   read again.
6. After dropping an end, ring the doorbell. The peer reads what is queued and then
   gets `BrokenPipe`.

The peer can write anything at any time. Each end keeps its own positions, reads the
shared ones and each length once, checks them, and copies packets with atomic loads.
A peer that breaks the layout ends the path with `InvalidInput`. It can still ring
without need or stop reading, so set an idle timeout.

A region serves one pair of ends. `create` refuses memory that is not zeroed, and
`join` memory another end joined, so a new peer needs new memory. The layout starts
with a version, uses the machine's byte order and holds 1200-byte packets.

`create` and `join` are `unsafe`, because the caller promises that nothing else in the
process touches the memory and that no process shrinks it. `SharedMemory` seals its
size on Linux and FreeBSD. Other systems cannot, so trust the peer there: shrinking
the object kills this process with `SIGBUS`.

System V segments have no identifier to pass on here. Use `SharedMemory`, which every
system with such segments has.

### RDMA connections

`RdmaLink` sends each packet as one message of an
[`RdmaConnection`](sockets.md#rdma-connections-linux), on 64-bit Linux with the `quic`
and `rdma` features. Both ends need this carrier.

1. Open both `RdmaEndpoint`s with a `message_size` of at least `RdmaLink::MESSAGE_SIZE`
   and four or more `messages`. Connect them, then call `RdmaLink::new`.
2. Wrap the carrier with `Local::new` and `LocalMode::Record`. Send what `poll` returns
   with `send`, and report the full length to `written` on success. Pass what `recv`
   returns to `receive_from` with `LocalRead::End`.
3. Call `arm`, then `recv` until it reports `WouldBlock`, then wait until the descriptor
   is readable. Keep calling `recv` when there is nothing but packets to send: it also
   takes the peer's reports.
4. After `send` reports `WouldBlock`, retry when the descriptor is readable and on a
   timer. The device does not signal that a message is free again.

An RDMA connection fails if a message finds no free one at the peer. So each end counts
its messages under way and says in a 4-byte header how many it has taken. An end that has
nothing to send reports in an empty message, for which the last free one is kept. A peer
that breaks the format ends the path with `InvalidData`.

### RDMA datagrams

`RdmaDatagramLink` sends each packet as one datagram of an
[`RdmaDatagramSocket`](sockets.md#rdma-datagrams-linux) to one peer, with the same
features as `RdmaLink`. Both ends need this carrier or one with the same format: a
datagram holds the packet and nothing else.

1. Open both sockets and exchange their addresses over another channel. Then call
   `RdmaDatagramLink::new` with the peer's. Its port and every one on the way need an MTU
   of 2048 bytes or more: a QUIC packet has up to 1200 bytes, and the next smaller MTU is
   1024. Ethernet gets there with jumbo frames.
2. Use `Local::new` and `LocalMode::Record` as for `RdmaLink`, and call `arm` in the same
   way. After `send` reports `WouldBlock`, retry on a timer.
3. When `recv` reports `InvalidInput`, a datagram from another sender or of a wrong length
   is gone: read on.

A sender can lie about its address, so only TLS tells who the peer is. A datagram that
finds no free message at its receiver is lost without a word, and QUIC sends its frames
again.

### IP carriers

Use `Endpoint` over UDP for standard QUIC on IPv4 or IPv6. Keep the
IPv6 scope ID when identifying a peer. The following tunnels require
agreement at both ends. Drive them with the same polling, retention
and shutdown rules as [local channels](#local-sockets-and-pipes).

**TCP.** Give `Local::tcp` a `Carrier<SocketAddr>` and the connected
stream. It checks the peer and returns the carrier intact on mismatch.
Use that stream exclusively, with one writer per direction. Pass
`LocalRead::Bytes` and retain any unread suffix. Two bytes in network
order precede each packet. TCP head-of-line blocking applies even to
QUIC DATAGRAMs. A replacement connection needs a fresh carrier.

**Linux SCTP.** Pass a new, dedicated, connected one-to-one
`SOCK_STREAM` SCTP socket and a stream number to `Sctp::new`.
It probes `SCTP_STATUS`, checks both negotiated stream limits and
subscribes to record metadata and notifications. It returns the socket
on refusal. Each end uses its own `Sctp::peer()` as the carrier key.
Association IDs are local to the socket. Agree on the same ordered
stream and PPID zero. Do not mix other streams, ancillary options or
readers on this socket.

Use `LocalMode::Record`. Wait for readiness through `AsFd`. Call
`Sctp::send` once per packet and report the full length to `written`
on success. Pass at least 1200 bytes to `Sctp::recv` and deliver the
returned slice with `LocalRead::End`. Retry on `WouldBlock` or
`Interrupted`. Close on other I/O errors, notifications, missing
`MSG_EOR`, truncation or metadata mismatch. The path retires before
another read can mistake a partial record's suffix for a packet.
See the [Linux SCTP ABI](https://github.com/torvalds/linux/blob/master/include/uapi/linux/sctp.h).

**Raw IP.** Reserve [experimental protocol 253](https://www.rfc-editor.org/rfc/rfc4727.html)
for one cooperating pair on an isolated network. Pin distinct unicast
endpoints with `RawIp::new`. On Linux, `open_v4` opens a connected
nonblocking socket subject to raw socket privileges. Send the packet
alone. Receive the entire IP packet, check for truncation and pass it
to `decode` before delivering one record. Paths that take complete IP packets,
such as a [tunnel](#tunnels), send what `encode` returns. Linux raw IPv6
sockets strip the header.

The decoder checks both endpoints, protocol, exact length, packet bound
and IPv4 header checksum. It rejects IPv4 options, visible fragments,
IPv6 extensions and link-local IPv6 addresses without a zone. Kernel
reassembly can precede delivery. A path requiring proof that no fragments
crossed the wire needs filtering before reassembly.

### Local sockets and pipes

Wrap a fixed-peer `Carrier` in `Local::new` before connecting or with an
Initial pending. Both ends choose the same wire format. A connected socket
or a pair of one-way pipes supplies both directions. The peer key includes
an incarnation, since a pathname, process ID or pipe instance can be reused.
Keep abstract names as bytes, including embedded zeros. Validate the actual
source before accepting addressed datagrams.

| `LocalMode` | Channels | Input |
|---|---|---|
| `Record` | Unix datagrams, sequenced packets, Windows message-mode pipes | One packet per message. Pass `LocalRead::End` for the final or only chunk. Pass `More` for each successful prefix reported with `ERROR_MORE_DATA`. |
| `Exclusive` | Unix streams, paired anonymous pipes or FIFOs, Windows byte pipes | Use `LocalRead::Bytes`. One writer owns each direction through all short writes of a frame. |
| `Atomic(limit)` | Byte channels guaranteeing indivisible writes of at least 1202 bytes | Same framing. Submit the whole frame in one write. Construction returns the carrier intact if the guarantee is too small. |

Unix socket pairs need no names. Windows AF_UNIX supports streams only.
Use `recv_unix` for nonblocking Unix socket input. It reports the sender
when available, rejects truncated data and closes unexpected descriptor
rights. On macOS, plain reads can leak rights. The helper requires
[Q13](quirks.md#q13-macos-marks-received-descriptors-close-on-exec-after-recvmsg)
even for a peer expected to send only data. Use trusted peers there.
For other receive paths check truncation metadata or read into at least
1201 bytes. Pass `Truncated` for discarded tails, then drain any remaining
pipe message before reading the next one.

- Call `receive_from` with the peer key. It consumes at most one packet.
  Resubmit any stream suffix. `Busy` consumes nothing. Poll output then
  retry. The adapter holds at most one incoming frame, including a complete
  packet waiting for a carrier reply to leave.
- Call `poll` after input, application activity and timer expiry. Copy the
  returned bytes into owned storage. Submit one write at a time. Call
  `written` once with the terminal byte count, including known progress on
  cancellation. Zero preserves the suffix. A short atomic or record write
  breaks the path. Close on unknown progress or invalid stream framing.
- At EOF, `eof` distinguishes a clean boundary, a held packet and a
  truncated frame. For graceful shutdown drive `close_all`, timers and
  output through `take_drained`. Cancel and reap outstanding reads and
  writes before dropping or replacing the path.

### Serial lines

A UART, a USB serial adapter or a pseudoterminal has no packet boundaries and can
lose, change or invent bytes. Wrap the carrier in `Local` with `LocalMode::Record`,
which adds no length prefix, and frame each packet with `LineFrame`. Give received
bytes to one `LineDecoder` per direction and pass each packet it returns to `Local`
with `LocalRead::End`.

`LineFrame` uses Consistent Overhead Byte Stuffing: a frame holds no zero byte
except one before it and one after it. So the next frame is whole again after any
noise. A frame that was cut or changed can still decode to a packet. QUIC
authenticates packets and drops that one, then resends what it lost.

- Both ends must agree to speak QUIC on the line. Neither side detects a modem,
  console or other device. Do not run this over a line whose peer you do not know.
- Set eight data bits and turn off all character processing, including XON/XOFF:
  a frame can hold any nonzero byte. `SerialControl` does this
  ([serial devices](quirks.md#serial-devices)).
- One writer owns each direction. After a short write, send the rest of the frame.
  To give a frame up, start the next one: its leading zero ends the cut frame.
- A frame is at most `LineFrame::LIMIT` bytes, 1207. At 115200 baud it takes about
  105 ms, so raise the initial round-trip estimate on slow lines.
- After an unplug or hangup, open the device again and use a fresh carrier.

SPI and I²C have no adapter.

### USB bulk endpoints

Two machines, or a host and a device that runs Linux, can exchange QUIC packets over a pair of
USB bulk endpoints. Wrap the carrier in `Local` with `LocalMode::Record` and send one packet per
transfer. The host uses [`usb::UsbBulk`](quirks.md#usb-bulk-transfers), and the device the
endpoint files of a FunctionFS gadget, which move one transfer per read or write.

- A transfer ends at a USB packet that is not full. If the length of a QUIC packet is a multiple
  of `UsbEndpoint::packet_size`, send an empty transfer after it. Otherwise the other end keeps
  waiting, or joins the packet to the next one.
- Receive into at least 1200 bytes, rounded up to whole USB packets, or a packet arrives in
  parts. `UsbBulk` rounds down to whole packets, so a `buffer_size` of 4096 fits every speed.
- Both ends must agree to speak QUIC. Do not run this over an interface of a device that you do
  not know.
- Bulk transfers have no timeout. Keep a receive pending, and cancel it when the connection ends.
- After an unplug, open the device again and use a fresh carrier.

### Segmented records

`quic::Records` wraps a fresh `Carrier` for a link with a fixed frame
budget of 17 to 1200 bytes. It splits each QUIC packet into
`quic::Segment`s and reassembles incoming segments with a
`quic::Reassembler`. Drive it like a carrier: `poll` until empty and send
each segment, then `advance`. Feed each received frame to `receive` or
`receive_from`, and wake at `deadline`.

A segment has a 16-byte header: magic `0x43`, format version `1`, zero
flags and reserved bytes, a 32-bit record ID, 16-bit offset and record
length, and 16-bit payload length. A record holds 1 to 1200 bytes and a
segment carries 1 to 1184 payload bytes. `Segment::decode` accepts only
this canonical form. It rejects unknown versions, nonzero reserved
fields, truncation, trailing bytes and ranges outside the record.

| Bound | Limit | When exceeded |
|---|---|---|
| Incomplete incoming records | 4, each 1200 bytes plus a coverage bitmap | `Busy`; retry after `deadline` or drop |
| Incomplete record lifetime | The caller's `ttl` | The record is discarded at `ttl` |
| Delivered IDs remembered | The highest one and the 63 before it | Older IDs are refused with `AlreadyExists`, except on [CAN](#can-fragments) and [radio](#ieee-802154) links, where they count as new |
| Finished record awaiting QUIC | 1 | `Busy` until `poll` drains the carrier's queued reply |
| Outgoing packet | 1, kept until its last segment is advanced | `poll` returns the same segment |
| Outgoing record IDs | 2^32 per value, starting at zero | `LimitReached`; replace the carrier |

Each record ID is delivered at most once. Exact duplicate fragments are
absorbed. A fragment whose bytes or record length conflict with earlier
fragments is refused with `InvalidInput`, and the reassembler stays
unchanged. Loss is left to QUIC, which retransmits in new records.

One `Records` value serves one peer incarnation. Replace it with the
peer. `receive_from` rejects segments from the previous incarnation
before reassembly, and the new value starts with empty slots and
window. `Records` copies every frame, so it owns no kernel-visible
buffers. Cancel and reap link I/O before dropping or replacing it.

### Crypto and trust

Linux, macOS, FreeBSD and Windows use the same per-configuration
[rustls AWS-LC provider](https://docs.rs/rustls/latest/rustls/crypto/aws_lc_rs/).
The constructors enable TLS 1.3 with AES-128-GCM, AES-256-GCM and
ChaCha20-Poly1305. They leave the process default untouched. The provider
owns key exchange, signature parsing, incremental transcript hashes,
randomness and QUIC packet/header keys. Charon supplies endpoint operations
through the `crypto` feature enabled by `quic`. Packet authentication
failure wipes the attempted plaintext before returning an error.

A native C toolchain builds AWS-LC. Windows ARM64 requires `clang-cl`
in the Visual Studio build environment. Set `CC_aarch64_pc_windows_msvc`
to its path if discovery fails.

AWS-LC seeds its random generator from CPU timing jitter and aborts the
process if that source fails its setup or health tests. Charon cannot
catch the abort. On Windows Server 2025 x64 as a KVM guest running
Hyper-V, 7 of at most 160 release test runs aborted (aws-lc-sys 0.47.0).
Return addresses on the stack of one crash dump point to
`tree_jitter_initialize`. Built with
`AWS_LC_SYS_NO_JITTER_ENTROPY=1`, which drops that source, 150 runs had no
abort. Whether to build that way is the application's choice.

`quic::client_config` uses `rustls-platform-verifier` and the OS trust
store. On Linux and FreeBSD it loads the system roots for WebPKI.
`quic::client_config_with_roots` accepts a caller-supplied root store.

`quinn-proto` ships its rustls glue only with `ring` or `aws-lc-rs`, so
`src/quic/crypto.rs` implements the `quinn_proto::crypto` traits over
`rustls::quic` for QUIC version 1. Endpoint crypto uses Charon's shared
primitives and packet/header protection uses the selected TLS suite:

| quinn-proto need | Source |
|---|---|
| packet and header protection | the suite's `rustls::quic` keys |
| Retry integrity tag (AES-128-GCM, fixed key and nonce) | `charon::crypto::aead_seal` over the pseudo-packet |
| address-validation token key (HKDF-SHA256, then AES-256-GCM with a zero nonce) | `KdfKey` and `kdf_derive`, then shared in-place AEAD with `AeadKey`; each token uses a distinct derived key |
| stateless-reset HMAC-SHA256 | `MacKey`, `mac_into` and constant-time `mac_verify` |

### Engine integration

- **Ownership:** `quic::Endpoint` owns its protocol endpoint, bounded
  connection table and preallocated send and receive buffers (`IoBuf::try_heap`).
  The caller owns the engine and socket registration. Quinn allocates its own
  protocol state, including connection state and received datagrams.
- **Send:** the adapter lowers a transmit to `NetOp::SendDatagram`.
  `SendMode::Single` requests one datagram per transmit. With
  `PreferOffload`, the adapter requests up to `MAX_IOV` datagrams.
  If offload admission returns `Unsupported`, the adapter sends the
  queued datagrams individually and disables batching. It preserves
  `Busy` for the caller to handle and treats accepted send failures as
  packet loss. Use a socket without configured default send segmentation.
- **Receive:** the adapter splits coalesced batches at the reported
  boundaries. It drops a receive with payload truncation, missing peer
  metadata or unknown boundaries and increments `discarded_receives`.
  Enable packet information on sockets that need explicit source address
  selection. ECN is left to Quinn's unmarked path.
- **Drive:** forward completions through `Endpoint::complete`. It
  returns unrelated completions intact. Call `Endpoint::drive` after
  completions and application changes. It services bounded receive batches
  and arms one engine timer for the earliest connection timeout.
- **Lifecycle:** `AddressValidation::Retry` validates the source before
  allocating the connection. `close_all` starts a graceful close and
  `take_drained` returns the connection and pending application events.
  `cancel_io` stops submissions and cancels outstanding operations.
  Keep forwarding completions until `is_quiescent` before unregistering
  the UDP socket.
- **macOS:** The adapter requires the existing `SendMsg` route, which on macOS
  requires a deployment target of 11.0 or later.
- **NetBSD and OpenBSD:** make the UDP socket nonblocking before registering it for
  `Endpoint`. The engine cannot change the mode of an internet socket there
  ([Q8](quirks.md#q8-a-sockets-blocking-mode-is-shared-by-its-duplicates)).
- **Redox:** `Local` works over nonblocking pipes, Unix streams and IPv4 TCP, always
  with framed packets, and `SharedQueue` between mappings in one process. Two processes
  exchanged packets too, but a Redox process that started another one can hang
  ([quirks](quirks.md)). `Endpoint`
  works over IPv4 with a nonblocking UDP socket. Schemes other than pipes and sockets promise
  no packet boundaries: treat one as a byte stream, with `LocalRead::Bytes`, and only
  if it has a reply direction. Completions come from the event scheme.

AWS-LC cross-compiles for Redox with Clang and relibc's headers. Clang must define
`__redox__`, and its own `stdatomic.h` must replace relibc's.

### Tests

Deterministic fixtures in `tests/unit/portable/quic/crypto.rs` run two
endpoints in memory with a synthetic `Instant`. They cover the handshake,
a lost first flight resent after the PTO, Retry with address validation,
the RFC 9001 Retry tag vector, the RFC 9001 A.3 AES Initial and A.5 ChaCha20 packet
with repeated masks, reordered datagrams, idle timeout, reset after an endpoint restart,
reset HMACs, token sealing and refused configurations. A forced 1-RTT key
update checks bidirectional delivery, reordered old-phase packets and
rejection after key retirement. The tests load a fixed P-256 certificate chain from DER fixtures and call AWS-LC through FFI, so Miri skips them. The kernel loopback
fixture in `tests/kernel/portable/quic.rs` exercises Retry, application
datagrams and cancellation through each applicable engine primary.

The local channel fixtures exchange stream data and a datagram reply
after losing the first Initial. Unix tests include descriptor disposal,
peer replacement, FIFO pairs and cancellation with a partial write.
VM tests cross vsock streams and sequenced packets, reuse both ports after
an abandoned frame, and cross Hyper-V loopback streams.
Bluetooth tests cross RFCOMM and L2CAP between two machines, with a
different MTU in each direction, and lose an adapter or the bond during a
receive.
CAN tests cross classical, FD and XL frames, ISO-TP and J1939 on virtual
buses, with a lost frame, another node reusing an identifier, an absent peer
and an interface that goes down.
Radio tests cross short, extended and mixed IEEE 802.15.4 addresses between
simulated radios, with a lost and a repeated frame, forged records, frames from
other nodes and PANs, an expired packet and an interface that is removed.
TIPC tests cross all four socket types within a node and between two, with two
servers of one service, a full, a closed and an unreachable peer, truncated
records and group events. Netlink tests cover malformed messages and batches, a
full and a closed peer, a reused port, multicast and another namespace.
Ethernet tests cross virtual pairs and VALE ports with and without a VLAN, with
foreign, malformed and overlong frames, a full queue and an interface that goes
down and away. Tunnel tests cross two TUN interfaces through the host's IPv4 and
IPv6 routing, and a TAP interface and its host. They change the MTU and delete an
interface. Shared memory tests cross two processes that sleep on their doorbells, and
kill one of them.
Windows tests cover AF_UNIX streams and byte and message pipes, including
reads that return `ERROR_MORE_DATA`. See [proofs](verification.md) for
the message-size bound.

[Architecture](architecture.md) · [Sockets](sockets.md) · [Options](options.md)
