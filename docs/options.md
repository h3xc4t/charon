# Resource setup by system

Charon applies typed setup to resources it creates. Callers configure
their own descriptors directly. `Inline` applies `SocketSetup` during
socket creation on Unix and for IPv4 and IPv6 TCP sockets on Windows.
It closes the new socket if setup fails. `AcceptSetup` applies before
accepted sockets reach the caller.
`OpenSetup` selects file caching. The types and platform implementations
live in `src/options.rs`.

Linux `Steering::Ebpf` in `SocketSetup` refuses a
socket array or load map at socket creation; pass steering maps through
`Engine::register_reuseport_listener` (verified with BPF privileges via
`cargo test --lib reuseport -- --ignored`). Admission for `ConnectSetup` and
`SetOption` inspects the socket without mutating it (`SO_DOMAIN`/`SO_TYPE`/
`SO_PROTOCOL` on Linux/FreeBSD, `SO_PROTOCOL_INFOW` on Windows, and
`getsockname` + `SO_TYPE` + `TCP_NODELAY` read on XNU, DragonFly, NetBSD
and OpenBSD).

## Tiers

Every option sits in exactly one tier, decided by where its result
exists:

| Tier | Type (sockets) | Where the result exists | Gate | Elsewhere |
|---|---|---|---|---|
| 1, most systems | `SocketSetup::common` | On both families (some Unix and Windows) | none | Routed per system; `Unsupported` at submit on a system with no route |
| 2, family | `SocketSetup::unix`, `SocketSetup::windows` | Only in one family | `cfg(unix)`, `cfg(windows)` | Does not compile; a Unix system with no route reports `Unsupported` |
| 3, one system | `SocketSetup::linux`, `::freebsd`, `::dragonfly`, `::apple` | On one system only | `cfg(target_os = ..)`, `cfg(target_vendor = "apple")` | Does not compile |

Windows is one system, so its family tier is also its system tier: Windows
options are tier 2.

- **Shape.** Each tier is a struct: a `bitflags` set for on/off options,
  and a typed field for every option that carries a value (`Option<..>`,
  a `Duration`, a `NonZero*`) or picks one of several (an enum, as
  `ReuseMode` does). A flag word alone cannot hold `SO_RCVBUF`'s size or a
  BPF program's descriptor, and two flags must never be able to express
  a contradiction (`SharedPort` already implies `RestartSafe`).
- **Tier 1 names results**, so one name can route to different mechanisms
  (`SharedPort`: `SO_REUSEPORT`, `SO_REUSEPORT_LB`, a shared `AcceptEx`
  listener). Tiers 2 and 3 may name mechanisms.
- **Gating.** Family and system tiers are `cfg`-gated fields and types:
  naming a Linux option on macOS is a compile error. Portable code uses tier 1 and `cfg` blocks of its own, and
  builds the setup from `Default` plus field assignments, since a struct
  literal cannot name a field that is compiled out.
- **Engine-owned options are in no tier.** An option charon sets itself
  for an operation it runs is not user-settable, because a user value
  could contradict the engine's state: non-blocking mode,
  `SO_UPDATE_ACCEPT_CONTEXT` and `SO_UPDATE_CONNECT_CONTEXT` (Windows,
  after `AcceptEx`/`ConnectEx`), `SO_ZEROCOPY` (`SendZeroCopy`), `TCP_ULP` `"tls"` and FreeBSD's
  `TCP_TXTLS_ENABLE` (kTLS), `SO_NOSIGPIPE` / `MSG_NOSIGNAL`, close-on-exec,
  and zero-copy packet/XDP ring setup (`XDP_UMEM_REG`, `XDP_UMEM_FILL_RING`,
  `XDP_UMEM_COMPLETION_RING`, `XDP_RX_RING`, `XDP_TX_RING`,
  `PACKET_RX_RING`, `PACKET_TX_RING`), whose rings charon owns.
- **Order.** Setup runs between `Socket` and `Bind` (options the kernel
  reads at bind or listen time must be set first); options that only
  apply after connect or accept, or change later, go through "After
  creation" below.

## After creation

A socket charon created ends in `Registered<'e, ..>`, and
the caller no longer holds its descriptor. Post-creation setup follows the same three tiers.

- **`AcceptSetup`.** `AcceptSetup` is
  carried by `SyscallOp::Accept` (`Option<&'fd AcceptSetup>`, copied at
  submission) and `Engine::submit_accept_stream` (`Option<AcceptSetup>`),
  and applied to each accepted socket before its completion or stream
  event reports it, so no other operation sees it unconfigured. On failure,
  the accepted socket is closed (`FailureEffect::NoEffect` on the caller's
  side; the peer saw a connection open and close).
- **`ConnectSetup`.** On Linux, Windows, FreeBSD, DragonFly, NetBSD, OpenBSD and Apple systems,
  `SyscallOp::ConnectWithSetup` accepts `TCP_NODELAY`, `SO_KEEPALIVE` and
  TCP keepalive parameters on registered IPv4 and IPv6 TCP streams. It
  checks the socket type, address family and TCP support before connect.
  Apple systems, DragonFly, NetBSD and OpenBSD, which lack `SO_PROTOCOL`, use the socket
  name for the family and a read-only `TCP_NODELAY` query on the
  unconnected stream. Windows reads `SO_PROTOCOL_INFOW`. OpenBSD has no
  TCP keepalive parameters and refuses them with `Unsupported`; TCP Fast
  Open is refused on NetBSD and OpenBSD.
  Options apply after connect and before success. If an option fails,
  the socket stays connected and earlier options may remain applied.
  The result is `FailureEffect::Uncertain`. Empty setup uses the plain
  connect route on every platform. Other platforms refuse nonempty setup.
  Use an operation graph for dependencies that wait for setup.
- **`OpenSetup` (built).** `SyscallOp::OpenAt` carries `setup: OpenSetup`
  (`CacheMode::{Cached, Direct}`) for unbuffered direct opens (`O_DIRECT`
  on Linux/FreeBSD/DragonFly/NetBSD, `F_NOCACHE` on Apple,
  `FILE_FLAG_NO_BUFFERING` on Windows).
- **`SetOption`.** `SyscallOp::SetOption` applies one `SocketOption`
  during execution on Inline with one system call: `TcpNoDelay(bool)`
  (`TCP_NODELAY`), `KeepAlive(bool)` (`SO_KEEPALIVE`, with the system's
  default timing), `Linger(Linger)` (`SO_LINGER`), `RecvBuffer` (`SO_RCVBUF`),
  `SendBuffer` (`SO_SNDBUF`), `Ttl` (`IP_TTL`), `HopLimit`
  (`IPV6_UNICAST_HOPS`), `Tos` (`IP_TOS`) or `TrafficClass` (`IPV6_TCLASS`).
  An IPv6-only option on an IPv4 socket fails with the kernel's error. The
  other tiers sit in variants that exist only on their systems:

  | Variant | Systems | Options |
  | --- | --- | --- |
  | `Unix(UnixOption)` | tier 2, Unix | `Congestion` (Linux, FreeBSD), `NotSentLowat` (Linux, Apple), `RecvLowat`, `MaxSegment` |
  | `Windows(WindowsOption)` | tier 2, Windows | `AckFrequency`, `KeepAliveVals`, each one `WSAIoctl` call |
  | `Windows(WindowsOption::HyperV)` | tier 3, `AF_HYPERV` sockets | `ConnectTimeout`, `ConnectedSuspend` |
  | `Windows(WindowsOption::Bluetooth)` | tier 3, `AF_BTH` RFCOMM sockets | `Authenticate`, `Encrypt`, `Mtu`, `MtuMin`, `MtuMax` |
  | `Linux(LinuxOption)` | tier 3 | `BusyPoll`, `PreferBusyPoll`, `BusyPollBudget`, `MaxPacingRate`, `Mark`, `Priority`, `QuickAck`, `UserTimeout`, `ThinLinearTimeouts`, `Cork` |
  | `Linux(LinuxOption::Vsock)` | tier 3, `AF_VSOCK` sockets | `BufferSize`, `BufferMin`, `BufferMax`, `ConnectTimeout` |
  | `Linux(LinuxOption::Netlink)` | tier 3, `AF_NETLINK` sockets | `Join`, `Leave`, `ExtendedAck`, `CapAck`, `StrictCheck` |
  | `Linux(LinuxOption::Tipc)` | tier 3, `AF_TIPC` sockets | `Importance`, `ConnectTimeout` |
  | `Linux(LinuxOption::Packet)` | tier 3, `AF_PACKET` sockets | `Join`, `Leave`, `QdiscBypass`, `IgnoreOutgoing` |
  | `Linux(LinuxOption::CanRaw)` | tier 3, `AF_CAN` sockets | `ErrorFilter`, `Loopback`, `ReceiveOwn`, `FdFrames`, `JoinFilters` |
  | `Linux(LinuxOption::IsoTp)` | tier 3, `AF_CAN` sockets | `FlowControl`, `Frames` |
  | `Linux(LinuxOption::J1939)` | tier 3, `AF_CAN` sockets | `SendPriority` |
  | `Linux(LinuxOption::Wpan)` | tier 3, `AF_IEEE802154` sockets | `RequestAck`, `Security`, `SecurityLevel` |
  | `Linux(LinuxOption::Bluetooth)` | tier 3, `AF_BLUETOOTH` sockets | `Security`, `ReceiveMtu`, `SendMtu`, `ClassicReceiveMtu`, `DeferSetup` |
  | `FreeBsd(FreeBsdOption)` | tier 3 | `FunctionBlock`, `UserCookie` |
  | `FreeBsd(FreeBsdOption::L2cap)` | tier 3, `AF_BLUETOOTH` L2CAP sockets | `ReceiveMtu`, `FlushTimeout`, `Encrypted` |
  | `Apple(AppleOption)` | tier 3 | `NoPush`, `ConnectTimeout`, `ServiceType` |

  A `UnixOption` without a route on the system fails with `Unsupported`. A
  missing privilege fails with `PermissionDenied`. Options that choose the
  route or the port (`SO_BINDTODEVICE`, `IP_BOUND_IF`, `SO_SETFIB`,
  `SO_RANDOMIZE_PORT`), transmit times and timestamps, and
  `SIO_CPU_AFFINITY` stay in the setups. Keep-alive timers take several calls and
  a failure part-way would leave some applied, so only `ConnectSetup` and
  `AcceptSetup`, which report that case above, set them. Linux,
  Windows, FreeBSD, DragonFly, NetBSD, OpenBSD and Apple systems admit registered IPv4 and IPv6 TCP streams after
  checking the socket type, address family and TCP support. The options for
  another family admit a registered socket of that family. Those for RFCOMM on Windows
  admit a borrowed one, because `Engine::register` takes no such socket. A stale
  registration returns `BadDescriptor`. Other borrowed sockets and incompatible
  descriptors are refused before mutation. A failed option call returns
  its normalized OS error as a completion. Canceling after Inline ran
  leaves the original result. The operation does not wait for unrelated
  work on the socket. Use a graph edge to order it before or after
  another operation. Engine-managed options are outside its scope.
- **Accepted sockets.** `AcceptSetup` sets only the options the caller
  names. The Unix accept fixture checks that a child inherits
  `SO_KEEPALIVE` and receives its requested `TCP_NODELAY` without changing
  the listener. Other inherited options depend on the kernel.

**Source** says how the option's existence was checked here: `libc`
0.2.191, `rustix` 1.1.6, `socket2` 0.6.5 or `windows-sys` 0.101.0 (its
definition in that crate's source, for that system), or *unverified*
(from documentation; to be checked before it becomes a field). "Not in
libc" (and "—" in the tables of other areas) means only that the
crates checked lack it; the system may not. Tier
placement is provisional until every cell of a row is settled: a row
with a "not in libc" cell may still move between tiers. Behaviour beyond existence is
verified by the tests that come with each field.

## Sockets

### Tier 1: most systems

| Option (result) | Linux | FreeBSD | DragonFly | macOS | Windows | Source |
|---|---|---|---|---|---|---|
| `ReuseMode::RestartSafe` | `SO_REUSEADDR` | same | same | same | `SO_EXCLUSIVEADDRUSE` | rustix, windows-sys |
| `ReuseMode::SharedPort` (shared *and* spread) | `SO_REUSEPORT` | `SO_REUSEPORT_LB` | `SO_REUSEPORT` | `Unsupported` | shared `AcceptEx` listener | rustix |
| No delay | `TCP_NODELAY` | same | same | same | same | rustix |
| Keepalive (idle, interval, count) | `SO_KEEPALIVE`, `TCP_KEEPIDLE`/`INTVL`/`CNT` | same | same | `TCP_KEEPALIVE` for idle | `TCP_KEEPIDLE` etc. | rustix, libc, windows-sys |
| Linger | `SO_LINGER` | same | same | same | same | rustix, windows-sys |
| Buffer sizes | `SO_RCVBUF`, `SO_SNDBUF` | same | same | same | same | rustix |
| IPv6 only | `IPV6_V6ONLY` | same | same | same | same | rustix, windows-sys |
| Hop limit, traffic class | `IP_TTL`, `IP_TOS`, `IPV6_UNICAST_HOPS`, `IPV6_TCLASS` | same | same | same | same | rustix, windows-sys (rustix leaves the traffic class out on Windows; whether Windows honours it is *unverified*) |
| Broadcast, multicast membership, loop, TTL | `SO_BROADCAST`, `IP_ADD_MEMBERSHIP`, … | same | same | same | same | rustix, windows-sys |
| Fast open | `TCP_FASTOPEN` | same | not in libc | `TCP_FASTOPEN` | `TCP_FASTOPEN` | libc, windows-sys; semantics differ per system (server queue length vs client flag): *unverified* |
| Software receive time (`SocketFlags::RX_TIMESTAMP`) | `SO_TIMESTAMPNS` | `SO_TIMESTAMP` | `SO_TIMESTAMP` | `SO_TIMESTAMP` | `Unsupported`; `SIO_TIMESTAMPING` needs an adapter that stamps frames ([#161](https://github.com/h3xc4t/charon/issues/161)) | libc |
| Received hop limit (`SocketFlags::RECV_HOP_LIMIT`) | `IP_RECVTTL`, `IPV6_RECVHOPLIMIT` | same | same | same | `IP_HOPLIMIT`, `IPV6_HOPLIMIT` | libc, windows-sys |
| Received traffic class (`SocketFlags::RECV_TRAFFIC_CLASS`) | `IP_RECVTOS`, `IPV6_RECVTCLASS` | same | IPv6 only | same as Linux | same as Linux | libc, windows-sys |
| UDP send segmentation (GSO/USO) | `UDP_SEGMENT` | not in libc | not in libc | not in libc | `UDP_SEND_MSG_SIZE` | libc, windows-sys |
| UDP receive coalescing (GRO/URO) | `UDP_GRO` | not in libc | not in libc | not in libc | `UDP_RECV_MAX_COALESCED_SIZE` | libc, windows-sys |
| `AF_UNIX` peer credentials (read-back) | `SO_PEERCRED` | `LOCAL_PEERCRED` | `LOCAL_PEERCRED` | `LOCAL_PEERCRED`, `LOCAL_PEERPID` | `SIO_AF_UNIX_GETPEERPID` | libc, macOS SDK `sys/un.h`, windows-sys; `Engine::peer_identity` |

NetBSD and OpenBSD use the rustix-backed rows above (`RestartSafe`, no delay,
linger, buffer sizes, IPv6 only, hop limit, multicast) plus `IP_TOS`,
`IPV6_TCLASS`, `SO_RCVLOWAT` and `TCP_MAXSEG`. NetBSD also sets the TCP
keepalive parameters. Packet information uses `IP_RECVDSTADDR` and
`IPV6_RECVPKTINFO`. The receive time uses `SO_TIMESTAMP`, the hop limit
`IP_RECVTTL` and `IPV6_RECVHOPLIMIT` (defined in charon: the libc crate
lacks them there), and the traffic class `IPV6_RECVTCLASS`; IPv4 reports
no TOS byte, so `RECV_TRAFFIC_CLASS` on an IPv4 socket is `Unsupported`. Fast open and the other
system-specific rows, including `SharedPort`, are `Unsupported` there. Native NetBSD 11.1 and OpenBSD
8.0 snapshot runs cover the connect-setup, keepalive and `SetOption` tests.

The two UDP rows are tier 1 and engine features at once. `RecvMsg`
reports the receive coalescing size in `ReceivedMessage::segments`
([sockets](sockets.md)). `SendMsg` and `SendMsgZeroCopy` take
`SendSegmentation::Offload(size)` to split one send into datagrams of
`size` bytes: a `UDP_SEGMENT` record on Linux, `UDP_SEND_MSG_SIZE` on
Windows. Before sending, the engine probes the socket for that option and
refuses with `Unsupported`, keeping the raw code, when the kernel lacks it;
FreeBSD and macOS always refuse ([quirks](quirks.md#socket-families-and-privileges)).
The kernel fails the whole send, sending nothing, when the payload needs more
segments than it allows (`tests/kernel/unix/engine/datagram_messages.rs`).

### Tier 2: Unix

| Option (result) | Linux | FreeBSD | DragonFly | macOS | Source |
|---|---|---|---|---|---|
| Accept once data arrived | `TCP_DEFER_ACCEPT` | `SO_ACCEPTFILTER` (`dataready`) | `SO_ACCEPTFILTER` | not in libc | libc |
| Congestion control by name | `TCP_CONGESTION` | same | not in libc | not in libc | rustix, libc |
| Unsent-data low-water mark | `TCP_NOTSENT_LOWAT` | not in libc | not in libc | `TCP_NOTSENT_LOWAT` | libc (Linux), macOS SDK `netinet/tcp.h` |
| Receive low-water mark | `SO_RCVLOWAT` | same | same | same | libc |
| Maximum segment size | `TCP_MAXSEG` | same | same | same | libc |
| Bind to an address not (yet) local | `IP_FREEBIND`, `IP_TRANSPARENT` | `IP_BINDANY` | not in libc | not in libc | libc |
| Received-on address | `IP_PKTINFO` | `IP_RECVDSTADDR` | `IP_RECVDSTADDR` | `IP_PKTINFO` | libc |
| `AF_UNIX` credential passing | `SO_PASSCRED` | `LOCAL_CREDS` | `LOCAL_CREDS` | — | libc (Linux, FreeBSD); not offered. `RecvMsg` takes no Unix datagrams, and `Engine::peer_identity` tells the peer of a stream |
| `AF_CAN` raw filters & loopback | `CAN_RAW_FILTER`, `CAN_RAW_ERR_FILTER`, `CAN_RAW_LOOPBACK`, `CAN_RAW_RECV_OWN_MSGS` | — | — | — (limited NetBSD) | `SetOption` with `LinuxOption::CanRaw`; `CanLink` sets the filter |

### Tier 2: Windows

| Option | Purpose | Source |
|---|---|---|
| `TCP_FAIL_CONNECT_ON_ICMP_ERROR`, `TCP_ICMP_ERROR_INFO` | Fail a connect on ICMP unreachable instead of retrying | windows-sys |
| `SIO_TCP_SET_ACK_FREQUENCY` | Delayed-ACK frequency. Windows 11 ARM64 takes only 1 and refuses 2, 3 and 255 with `WSAEINVAL` | windows-sys |
| `SO_RANDOMIZE_PORT`, `SO_REUSE_UNICASTPORT`, `SO_PORT_SCALABILITY` | Outbound port allocation | windows-sys |
| `SIO_CPU_AFFINITY`, `SIO_QUERY_RSS_PROCESSOR_INFO` | Receive-side scaling: associate a socket with a processor (a different result from Linux's `SO_INCOMING_CPU`, which picks a listener of a group) | windows-sys |
| `TCP_TIMESTAMPS` | TCP timestamp option | windows-sys |
| `SIO_LOOPBACK_FAST_PATH` | Loopback fast path; not offered, because Microsoft deprecated it | windows-sys |
| `SIO_KEEPALIVE_VALS` | Older route for keepalive timing (tier 1 uses `TCP_KEEPIDLE` where present) | windows-sys |
| `AF_BTH`: `SO_BTH_AUTHENTICATE`, `SO_BTH_ENCRYPT`, `SO_BTH_MTU`, `SO_BTH_MTU_MIN`, `SO_BTH_MTU_MAX` | Bluetooth RFCOMM authentication, encryption and MTU negotiation: `SetOption` with `WindowsOption::Bluetooth` | windows-sys, [Bluetooth socket options](https://learn.microsoft.com/en-us/windows/win32/bluetooth/bluetooth-and-socket-options) |
| `AF_HYPERV`: `HVSOCKET_CONNECT_TIMEOUT`, `HVSOCKET_CONNECTED_SUSPEND` | Hyper-V socket connect timeout and VM suspend behaviour: `SetOption` with `WindowsOption::HyperV` | windows-sys |

### Tier 3: one system

**Linux**

| Option | Purpose | Source |
|---|---|---|
| `Steering::IncomingCpu` | `SO_INCOMING_CPU`: prefer the listener on the CPU that took the packet | rustix |
| `Steering::Classic(program)` | `SO_ATTACH_REUSEPORT_CBPF`: a classic BPF program picks the listener | libc (`linux_uapi`) |
| `Steering::Program(..)` | `SO_ATTACH_REUSEPORT_EBPF` with a `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY`, and the least-loaded mode below | libc (`linux_uapi`) |
| Busy polling | `SO_BUSY_POLL`, `SO_PREFER_BUSY_POLL`, `SO_BUSY_POLL_BUDGET`; `SO_INCOMING_NAPI_ID` read back | libc (`linux_uapi`) |
| Pacing | `SO_MAX_PACING_RATE`, `SO_TXTIME`; per-send `SCM_TXTIME` through `SendMsg::transmit_time` ([sockets](sockets.md)) | libc (`linux_uapi`), rustix |
| Transmit timestamps | `SO_TIMESTAMPING` software transmit reports (`LinuxFlags::TX_TIMESTAMP`), read with `ReceiveControl::TransmitTimestamps` ([sockets](sockets.md)) | libc (`linux_uapi`) |
| Routing marks | `SO_MARK`, `SO_PRIORITY`, `SO_BINDTODEVICE` | libc (`linux_uapi`) |
| TCP timing | `TCP_QUICKACK`, `TCP_USER_TIMEOUT`, `TCP_THIN_LINEAR_TIMEOUTS`, `TCP_CORK` | libc |
| `AF_PACKET` options | `PACKET_ADD_MEMBERSHIP`, `PACKET_DROP_MEMBERSHIP`, `PACKET_QDISC_BYPASS`, `PACKET_IGNORE_OUTGOING` | `SetOption` with `LinuxOption::Packet` |
| `AF_PACKET` ring and control options | `PACKET_VERSION`, `PACKET_LOSS`, `PACKET_TIMESTAMP`, `PACKET_FANOUT`, `PACKET_AUXDATA` | `PacketReceiveRing` sets the version, timestamp and fanout, `PacketSocket` the auxiliary data; `PacketTransmitRing::open_skipping` sets `PACKET_LOSS` |
| `AF_XDP` options | `XDP_MAX_TX_SKB_BUDGET` (Linux 6.17) | `XdpSocket::set_transmit_budget`. The others set up the rings, which `XdpSocket` owns |
| `AF_CAN` Linux formats and filter | `CAN_RAW_FILTER`, `CAN_RAW_FD_FRAMES`, `CAN_RAW_XL_FRAMES` | set by `quic::CanLink::open` |
| `AF_CAN` raw switches | `CAN_RAW_ERR_FILTER`, `CAN_RAW_LOOPBACK`, `CAN_RAW_RECV_OWN_MSGS`, `CAN_RAW_FD_FRAMES`, `CAN_RAW_JOIN_FILTERS` | `SetOption` with `LinuxOption::CanRaw` |
| ISO-TP options | `CAN_ISOTP_RECV_FC`, `CAN_ISOTP_LL_OPTS` | `SetOption` with `LinuxOption::IsoTp`. `CAN_ISOTP_OPTS` is left out: `CanLink::iso_tp` checks its one-way flags once |
| J1939 options | `SO_J1939_SEND_PRIO` | `SetOption` with `LinuxOption::J1939`. `SO_J1939_PROMISC` is left out: `CanLink::j1939` checks it once |
| `AF_NETLINK` options | `NETLINK_ADD_MEMBERSHIP`, `NETLINK_DROP_MEMBERSHIP`, `NETLINK_EXT_ACK`, `NETLINK_CAP_ACK`, `NETLINK_GET_STRICT_CHK` | `SetOption` with `LinuxOption::Netlink`. `NETLINK_PKTINFO` and `NETLINK_NO_ENOBUFS`, which hides lost messages, are not offered |
| `AF_VSOCK` options | `SO_VM_SOCKETS_BUFFER_SIZE`, `SO_VM_SOCKETS_BUFFER_MIN_SIZE`, `SO_VM_SOCKETS_BUFFER_MAX_SIZE`, `SO_VM_SOCKETS_CONNECT_TIMEOUT` | `SetOption` with `LinuxOption::Vsock` |
| `AF_BLUETOOTH` options | `BT_SECURITY`, `BT_RCVMTU` | `SetOption` with `LinuxOption::Bluetooth` |
| `AF_BLUETOOTH` set-up and size options | `BT_DEFER_SETUP`, `BT_SNDMTU`, `L2CAP_OPTIONS` | `SetOption` with `LinuxOption::Bluetooth`. Of `L2CAP_OPTIONS` it sets the incoming MTU, and `Records::l2cap` reads the outgoing one |
| `AF_IEEE802154` options | `WPAN_WANTACK`, `WPAN_SECURITY`, `WPAN_SECURITY_LEVEL` | `SetOption` with `LinuxOption::Wpan` |
| `AF_TIPC` options | `TIPC_IMPORTANCE`, `TIPC_CONN_TIMEOUT`; `TIPC_DEST_DROPPABLE` (only [`quic::Local::tipc`](quic.md#tipc) turns it off) | `SetOption` with `LinuxOption::Tipc` |
| `AF_ALG` options | `ALG_SET_KEY`, `ALG_SET_AEAD_AUTHSIZE` | libc; not offered. An option value is copied and printed freely, so a key does not belong in one |

**FreeBSD**

| Option | Purpose | Source |
|---|---|---|
| `SO_REUSEPORT_LB` | Route of `SharedPort` | libc |
| `TCP_FUNCTION_BLK` | Choose the TCP stack (e.g. RACK, BBR) | libc |
| `SO_SETFIB` | Routing table | libc |
| `SO_USER_COOKIE` | Tag for packet filters | libc |
| `AF_BLUETOOTH` options | `SO_L2CAP_IMTU`, `SO_L2CAP_FLUSH`, `SO_L2CAP_ENCRYPTED` | `SetOption` with `FreeBsdOption::L2cap`, on L2CAP sockets only: an RFCOMM socket reports success and ignores them. `SO_L2CAP_OFLOW` is not offered, and the `SO_RFCOMM_*` can only be read (`ng_btsocket.h`) |
| `AF_HYPERV` (guest) options | None: `hv_sock.c` handles no socket option | FreeBSD source |

**DragonFly:** `SO_REUSEPORT` is the route of `SharedPort`;
no option of its own catalogued yet.

**macOS**

| Option | Purpose | Source |
|---|---|---|
| `TCP_CONNECTIONTIMEOUT` | Connect timeout, `AppleOption::ConnectTimeout` | macOS SDK `netinet/tcp.h` |
| `SO_NET_SERVICE_TYPE` | Service class, `AppleOption::ServiceType` | macOS SDK `sys/socket.h` |
| `AF_SYSTEM` options | `SYSPROTO_CONTROL` control-socket setup | `quic::Tunnel` connects its own control socket |
| `AF_NDRV` options | `NDRV_SETDMXSPEC` demux filter setup | `quic::Ndrv` sets its own filter |
| `AF_VSOCK` options | None: `sys/vsock.h` defines addresses and one `ioctl` | macOS SDK |

### Least-loaded steering (Linux, eBPF)

The caller loads an `SK_REUSEPORT` program, a
`BPF_MAP_TYPE_REUSEPORT_SOCKARRAY` and an mmapable `BPF_MAP_TYPE_ARRAY`
of per-shard counters. The program chooses a least-loaded shard with
`bpf_sk_select_reuseport`. Closing-listener migration is program policy.

The Linux map helpers query descriptor metadata with
`BPF_OBJ_GET_INFO_BY_FD`. Insertion uses `BPF_NOEXIST` to reserve an
empty shard. An occupied shard keeps its listener. The kernel releases
its entry when the listener's final descriptor closes, including any
duplicates. [Linux reuseport array implementation](https://github.com/torvalds/linux/blob/v6.8/kernel/bpf/reuseport_array.c)

Use `Engine::register_reuseport_listener` after `listen` and before
accepting connections. It consumes an already listening TCP socket and
returns it on refusal. The engine reserves registration space before
insertion, then uses the ordinary descriptor on both Linux primaries.
Unregister returns the still-enrolled socket. Close its last descriptor
to release the shard. Keep the map alive while it is in use.

`Steering::Ebpf` attaches the program when the socket is created, which
gives that socket its own reuseport group. Linux then refuses its
`listen` with `EADDRINUSE` while another socket is bound to the port and
not yet listening. Listen on the steering socket before binding the
other shards.

`reuseport_selector_picks_the_published_shard` loads a selector,
publishes two listeners on one port and accepts on the selected shard.
An empty shard refuses the connection without falling back to the other
listener, and a listener republished in that shard receives the next
one. It passed as root on Linux 6.1 x86_64 with epoll and io_uring; a
selector naming the other shard fails it.

Pass the load map to `Engine::register_reuseport_listener` to publish
the shard's advisory connection count. The engine is the only writer of
that slot while the listener is registered. It counts only connections
the caller registers through `Engine::register_connection`, which names
the listener: an accepted socket leaves the engine as an owned value, so
the engine cannot see its lifetime otherwise. Registration publishes 0.
Each counted connection adds one while registered and uncounts when
unregistered or detached. Unregistering or detaching the listener, or the
end of the engine's scope, publishes 0. A connection still registered
then stays uncounted. The engine stores the count with a relaxed store
into the mmapped slot, not a read-modify-write, so a second writer is
overwritten. A refused registration leaves both maps unchanged.

`reuseport_listener_publishes_registered_connections` checks those values
through `BPF_MAP_LOOKUP_ELEM`, a refused occupied shard, a cancelled
accept, a full registration table, a detached connection, a listener
without a load map and a stale listener. It passed as
root on Linux 6.1 x86_64 with epoll and io_uring; without the final store
of 0 it fails.
Without a steering program, `SharedPort` uses the kernel hash.

## Other areas

Same three tiers, each on the setup of the operation that creates or
changes the resource. The tables list candidates as well as fields; the
text after a table names what is built.

### Opening files (`OpenAt`)

| Result | Linux | FreeBSD | macOS | Windows | Tier | Source |
|---|---|---|---|---|---|---|
| Bypass the page cache | `O_DIRECT` | `O_DIRECT` | `F_NOCACHE` (after open) | `FILE_FLAG_NO_BUFFERING` | 1 | libc, windows-sys |
| Write through | `O_DSYNC` | `O_DSYNC` | `O_DSYNC` | `FILE_FLAG_WRITE_THROUGH` | 1 | libc, windows-sys |
| Resolve beneath a directory | `openat2` `RESOLVE_BENEATH` | `O_RESOLVE_BENEATH` | `O_RESOLVE_BENEATH` | — | 2 (Unix) | libc, macOS SDK `sys/fcntl.h` |
| Follow no symbolic link | `openat2` `RESOLVE_NO_SYMLINKS` | — | `O_NOFOLLOW_ANY` | — | 2 (Unix) | libc |
| Unnamed temporary file | `O_TMPFILE` | — | — | — | 3 | libc |
| Open by descriptor alone | — | `O_EMPTY_PATH` | — | — | 3 | libc |

A path restriction that the system lacks is `Unsupported` before the open.
`open(2)` ignores a flag it does not know, so on Apple systems and FreeBSD
each such open first opens a path that the flag must refuse: `/` for
`BENEATH`, the symbolic link `/etc` for `NO_SYMLINKS`. A kernel that opens
it gets `Unsupported` instead of an unconfined path. macOS before
15.4 does so for `BENEATH`. macOS 15.4 and later 15 releases refuse the path
with `EACCES`, macOS 26 and FreeBSD with `ENOTCAPABLE`. `EACCES` proves the
flag only if `/` opens without it.

Bypassing the page cache (`OpenSetup::direct()`, `CacheMode::Direct`, in
`src/options.rs` and `src/direct.rs`) uses
`O_DIRECT` on Linux, FreeBSD, DragonFly and NetBSD (OpenBSD has no direct
I/O and refuses it with `Unsupported`), `fcntl(F_NOCACHE, 1)` immediately
after opening on Apple (closing the new descriptor cleanly on error), and
`FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING` flags (`sys::windows::open_flags`)
for Windows handles. At registration, `Engine` probes alignment requirements
(`STATX_DIOALIGN` falling back to `BLKSSZGET` or `fstatvfs`/page size on Linux;
`fstatvfs` on BSD/Apple; `FileModeInformation` `FILE_NO_INTERMEDIATE_BUFFERING`
+ `FileStorageInfo` + `FileAlignmentInformation` on Windows), preserves
`Option<DirectAlign>` across `Engine::detach` / `adopt` via `parcel::Descriptor`,
exposes it through `Engine::direct_align`, and enforces strict-provenance pointer,
offset, length, and `max_io_bytes` checks in `ReadDirect` / `WriteDirect` before
any driver sees the operation. Descriptors opened in direct mode reject cached
`Read`, `Write`, `Transfer`, and cached seekable graph transfers with
`ErrorKind::InvalidInput`, and cached descriptors likewise reject `ReadDirect`
and `WriteDirect`.

### Durability (`Sync`)

| Result | Linux | FreeBSD | macOS | Windows | Source |
|---|---|---|---|---|---|
| On stable storage | `fsync`, `fdatasync` | same | `F_FULLFSYNC` | `FlushFileBuffers` | libc |
| Ordered, not flushed | — | — | `F_BARRIERFSYNC` | — | libc |

The Apple pool issues `F_FULLFSYNC` for both values of `data_only`.
On these systems `fsync` flushes to the drive, and `F_FULLFSYNC` also
requests that the drive flush its cache. Filesystem errors from
`F_FULLFSYNC` reach the caller as failed completions.
[Apple's `fsync` manual](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/man/man2/fsync.2),
[Apple's `fcntl` manual](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/man/man2/fcntl.2).

### Access advice and allocation

| Result | Linux | FreeBSD | macOS | Windows | Tier | Source |
|---|---|---|---|---|---|---|
| Read-ahead advice | `posix_fadvise`, `readahead` | `posix_fadvise`, `F_RDAHEAD` | `F_RDADVISE`, `F_RDAHEAD` | `FILE_FLAG_SEQUENTIAL_SCAN` / `RANDOM_ACCESS` at open | 1 | libc, windows-sys; Windows `OpenSetup::with_pattern` |
| Preallocate | `fallocate`, `posix_fallocate` | `posix_fallocate` | `F_PREALLOCATE` | `FileAllocationInformation` | 1 | libc, windows-sys |
| Deallocate a range in place | `FALLOC_FL_PUNCH_HOLE` with `FALLOC_FL_KEEP_SIZE` | — | `F_PUNCHHOLE` | — | 1 | libc |
| Clone or copy extents | `FICLONE`, `copy_file_range` | `copy_file_range` | `clonefile`, `fcopyfile` | `FSCTL_DUPLICATE_EXTENTS_TO_FILE` | 1 (`Transfer`) | libc, windows-sys |

Charon uses `F_PUNCHHOLE` for `Fallocate(PunchHole)` on Apple systems.
The file system checks alignment and keeps the file's logical length.
[Apple's `fcntl` manual](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/man/man2/fcntl.2).

### Memory (`Reservation`, `VmCommit`, `MemMap`, `Slab`)

| Result | Linux | FreeBSD | macOS | Windows | Tier | Source |
|---|---|---|---|---|---|---|
| Large pages | `MAP_HUGETLB`, `MADV_HUGEPAGE` | `MAP_ALIGNED_SUPER` | `VM_FLAGS_SUPERPAGE_SIZE_2MB` | `MEM_LARGE_PAGES` (needs `SeLockMemoryPrivilege`) | 1 | libc, windows-sys |
| Prefetch hint | `MADV_WILLNEED` | `MADV_WILLNEED` | `MADV_WILLNEED` | `PrefetchVirtualMemory` | Default on whole pages | [Windows API](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-prefetchvirtualmemory) |
| Populate now | `MAP_POPULATE`, `MADV_POPULATE_*` | `MAP_PREFAULT_READ` | — | — | 1 | libc |
| Leave out of core dumps | `MADV_DONTDUMP` | `MAP_NOCORE` | — | — | 2 (Unix) | libc |
| Free lazily | `MADV_FREE` | same | same | `MEM_RESET` | 1 | libc, windows-sys; not offered, as the memory may change at any later time (`Advice`) |
| Executable JIT memory | — | — | `MAP_JIT` | — | 3 | libc |

### Engine and backends (`Config`)

The io_uring setup flags have no `Config` field:

- **`SQPOLL` breaks a promise.** `submit` returns ownership when the kernel refuses
  an entry, so it must know that the kernel consumed the entry. A polling kernel
  thread consumes it later.
- **`SINGLE_ISSUER`, `COOP_TASKRUN` and `DEFER_TASKRUN` gain nothing measurable on
  sockets.** On Linux 7.3.4 `DEFER_TASKRUN` saved about 40 ns on a `NOP`
  ([#42](https://github.com/h3xc4t/charon/pull/42)).
  Median, lowest and highest of seven interleaved release runs on Linux 7.3.9,
  x86_64 bare metal with 36 CPUs, with little else running:

  | Flags | TCP echo, 64 bytes (µs) | 16 socket pairs, per operation (ns) | 16 TCP streams, per receive (ns) |
  | --- | --- | --- | --- |
  | none | 15.0 (14.7 to 15.8) | 1256 (1235 to 1320) | 2122 (2047 to 2180) |
  | `SINGLE_ISSUER` | 15.4 (15.2 to 17.5) | 1255 (1203 to 1348) | 2078 (2021 to 2147) |
  | `COOP_TASKRUN` | 15.0 (14.8 to 15.7) | 1228 (1218 to 1455) | 2078 (2018 to 2209) |
  | `SINGLE_ISSUER`, `DEFER_TASKRUN` | 15.1 (14.5 to 15.8) | 1251 (1144 to 1335) | 2108 (2017 to 2199) |

  The last two also set `TASKRUN_FLAG`. The benchmark is not in the repository.

  With the `round_trips` benchmark of `tests/runtimes` (Linux 7.3 x86_64, median of
  five runs, µs per round trip), `IORING_RECVSEND_POLL_FIRST` on receives makes as
  little difference:

  | Flags | 1 connection | 64 connections |
  | --- | --- | --- |
  | none | 10.0 | 7.8 |
  | `COOP_TASKRUN` | 9.9 | 7.8 |
  | `SINGLE_ISSUER`, `DEFER_TASKRUN` | 9.4 | 7.7 |
  | `POLL_FIRST` | 9.7 | 7.7 |
  | `SINGLE_ISSUER`, `DEFER_TASKRUN`, `POLL_FIRST` | 9.4 | 7.7 |

  `DEFER_TASKRUN` also delivers completions only to a call that asks for them, so
  `reap` would need a system call to see them.
- **A registered ring descriptor, `NO_IOWAIT` and `NO_SQARRAY` gain nothing measurable
  either.** The same benchmark later, on Linux 7.3.9 with smaller operations, median of
  seven interleaved runs:

  | Flags | 1 connection | 64 connections |
  | --- | --- | --- |
  | none | 9.2 | 7.2 |
  | `IORING_ENTER_REGISTERED_RING` | 9.1 | 7.2 |
  | `IORING_ENTER_NO_IOWAIT` | 9.3 | 7.2 |
  | `IORING_SETUP_NO_SQARRAY` | 9.3 | 7.2 |
  | all three | 9.0 | 7.2 |

Two hints of other runtimes are not used, and were not measured. `IORING_CQE_F_SOCK_NONEMPTY`
tells that a socket has more to read, and Tokio takes a short read as a sign that it has not.
An engine starts a receive only when it is given one, and the state of the socket may have
changed by then.

The engine never sets `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` on a handle. No call can clear
it, and `unregister` and `detach` give the handle back to the caller.

### Processes

[`Spawn`](architecture.md#processes-pipes-and-locks) sets the standard
handles, environment and directory everywhere. Two options exist on one
system each and place the child as the kernel creates it:

| Option | System | Mechanism | Gate |
|---|---|---|---|
| `ChildCommand::cgroup` | Linux 5.9 and later, version 2 control groups | `clone3(2)` with `CLONE_INTO_CGROUP` | `Quirks::POOL_MAY_WAIT` (T1, P8) |
| `ChildCommand::job` | Windows | `PROC_THREAD_ATTRIBUTE_JOB_LIST` | none |

## Raw controls

On a socket or file charon holds, the caller has no descriptor. The raw
control operations require the gates below. `RawFcntl` (`FcntlCall`,
`charon::hazmat::unchecked_fcntl` for commands outside the table) and
`RawIoctl` (`charon::hazmat::ioctl`) and `RawUringCmd`
(`charon::hazmat::uring_cmd` and `uring_cmd128`, io_uring only) are built.

| Operation | Tier | Gate | Why |
|---|---|---|---|
| `RawIoctl` | T3 | `unsafe`, `charon_hazmat`, `charon::hazmat` | The driver defines what the argument means, outside charon's view; unverified claim: it touches only the memory the request names, and keeps no pointer |
| `RawUringCmd` | T3 | io_uring only, with 16-byte `IORING_OP_URING_CMD` or probed 80-byte `IORING_OP_URING_CMD128` | Same claim, asynchronous: an attached buffer stays engine-owned until the terminal completion; unverified claim: the driver touches only the memory the command names, and none after it completes |
| `RawFcntl`, command in charon's table | T2 | `unsafe fn` for a pointer argument (`FcntlCall::pointer`); none and integer arguments are safe | The command set is closed per system; the table gives each pointer argument's direction and size, checked at submit (Kani over the table); the caller vouches the memory stays valid until the terminal completion |
| `RawFcntl`, command not in the table | T3 | as `RawIoctl` | Same reason as `RawIoctl` |

- **Engine state is guarded.** Through the table charon refuses
  commands that change what the engine relies on (`F_SETFL` clearing
  `O_NONBLOCK` or setting `O_APPEND`, `O_DIRECT` or `O_ASYNC`;
  `F_SETFD`; `F_SETOWN`, `F_SETOWN_EX`, `F_SETSIG`, `F_NOTIFY` and
  `F_SETLEASE`, which have the kernel signal the process; the options in
  no tier); through `RawIoctl`
  and `RawUringCmd` (`FIONBIO`) not doing so is part of the `# Safety`
  obligation.
- **Blocking commands** (`F_SETLKW`, any command not in the table)
  never run `Inline`; they reach the pool only behind
  `Quirks::RAW_CONTROL_MAY_BLOCK` (P8), on a registered target. So does
  every Unix `RawIoctl` request.

On Windows, use `charon::hazmat::device_io_control` to construct
`SyscallOp::DeviceIoControl` under the same T3 gate. IOCP admits only the
read-only `METHOD_BUFFERED` `FSCTL_GET_COMPRESSION` (no input, two-byte
little-endian compression format written to a writable output buffer) on
registered overlapped disk handles without `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`
(refusing borrowed/synchronous handles and other codes intact). Both immediate
success and `ERROR_IO_PENDING` settle once from the completion packet; failure
and cancellation return an empty output, and `CancelIoEx` cancels outstanding
requests while the engine retains the handle, output buffer and `OVERLAPPED`
through completion or teardown. On Linux, `charon::hazmat::uring_cmd128` uses
`IORING_OP_URING_CMD128` on mixed-width (`IORING_SETUP_SQE_MIXED`) rings,
reserving two adjacent SQEs and padding ring wrap with an internal NOP whose
success CQE is skipped and whose failure CQE stays internal. See
[native runs](native-runs.md) for Windows NTFS/FAT verification commands.

What a raw control reaches on several systems is a typed, safe
operation or setup instead, in the tiers above:

| Result | Linux | FreeBSD | macOS | Windows | Tier | Source |
|---|---|---|---|---|---|---|
| Bytes waiting to be read | `FIONREAD`, `SOCKET_URING_OP_SIOCINQ` | `FIONREAD` | `FIONREAD` | `FIONREAD` | 1 | libc, linux-raw-sys, windows-sys |
| Bytes not yet sent | `SIOCOUTQ` (`TIOCOUTQ`), `SOCKET_URING_OP_SIOCOUTQ` | `FIONWRITE` | `SO_NWRITE` | — | 2 (Unix) | libc (`TIOCOUTQ`, `FIONWRITE`), linux-raw-sys; `SO_NWRITE` in libc |
| On stable storage | `fsync` | `fsync` | `F_FULLFSYNC` | `FlushFileBuffers` | 1 (`Sync`, "Durability") | libc |
| Clone extents, no copy | `FICLONE`, `FICLONERANGE` | — | `fclonefileat` (whole file) | `FSCTL_DUPLICATE_EXTENTS_TO_FILE` (ReFS) | 1; `Unsupported` where the file system refuses, a copy only behind the P10 flag | libc, linux-raw-sys, windows-sys |
| Block device size | `BLKGETSIZE64` | `DIOCGMEDIASIZE` | `DKIOCGETBLOCKCOUNT` × `DKIOCGETBLOCKSIZE` | `IOCTL_DISK_GET_LENGTH_INFO` | 1 | linux-raw-sys, windows-sys, macOS SDK and FreeBSD `sys/disk.h` |
| Preallocate | `fallocate` | `posix_fallocate` | `F_PREALLOCATE` | `FileAllocationInformation` | 1 ("Access advice and allocation") | libc, windows-sys |
| Pipe buffer size | `F_SETPIPE_SZ` | — | — | — | 3 | libc |

FreeBSD's `copy_file_range` may share blocks on ZFS (block cloning) but
does not promise it, so it is a copy route, not a clone.

## Open questions

- **Verification.** Every *unverified* entry is checked against the
  system's headers or documentation before it becomes a field; existence
  says nothing of behaviour, which each field's tests pin.
---
