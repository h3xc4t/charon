# Options per system (planned)

Typed setup charon applies to resources **it creates** (decision 43 in
`docs/architecture.md`, amending decision 42): sockets first, then the
other areas below. On a descriptor the caller owns, options stay the
caller's (`std`, rustix, socket2). The socket types and Linux reuseport
steering exist in `src/options.rs`. `SocketSetup` is wired: a `Socket`
that carries one is created and set up by `Inline` during `submit`, on
Unix, and a setup that fails rejects the operation with the socket
closed (`docs/architecture.md`, "Order from here", step 4). When charon
expands beyond IPv4/IPv6 to all OS socket families (`docs/sockets.md`,
decision 47), `SocketSetup`, `AcceptSetup`, `ConnectSetup` and `SetOption`
cover those families in the same three tiers with family matching
enforced at compile time or at submit, and OpenBSD, NetBSD, Solaris and
illumos join the tables alongside Linux, FreeBSD, DragonFly, macOS and
Windows. Not wired yet: `AcceptSetup` and `ConnectSetup` (no `Accept` or
`Connect` carries them), non-IP family options, the eBPF socket-array insert after `Listen` and the load counter
(a setup naming either map is refused `Unsupported`), and Windows. The
raw `fcntl` table and its guards exist in `src/sys/fcntl.rs`, unwired. This file is the catalogue the types
are written from, and the research behind it.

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
  naming a Linux option on macOS is a compile error (AGENTS §1, the top
  rung). Portable code uses tier 1 and `cfg` blocks of its own, and
  builds the setup from `Default` plus field assignments, since a struct
  literal cannot name a field that is compiled out.
- **Engine-owned options are in no tier.** An option charon sets itself
  for an operation it runs is not user-settable, because a user value
  could contradict the engine's state: non-blocking mode,
  `SO_UPDATE_ACCEPT_CONTEXT` and `SO_UPDATE_CONNECT_CONTEXT` (Windows,
  after `AcceptEx`/`ConnectEx`), `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`
  (IOCP), `SO_ZEROCOPY` (`SendZeroCopy`), `TCP_ULP` `"tls"` and FreeBSD's
  `TCP_TXTLS_ENABLE` (kTLS), `SO_NOSIGPIPE` / `MSG_NOSIGNAL`, close-on-exec,
  and zero-copy packet/XDP ring setup (`XDP_UMEM_REG`, `XDP_UMEM_FILL_RING`,
  `XDP_UMEM_COMPLETION_RING`, `XDP_RX_RING`, `XDP_TX_RING`,
  `PACKET_RX_RING`, `PACKET_TX_RING`) once charon owns those rings.
- **Order.** Setup runs between `Socket` and `Bind` (options the kernel
  reads at bind or listen time must be set first); options that only
  apply after connect or accept, or change later, go through "After
  creation" below.

## After creation

A socket charon created ends in `Registered<'e, ..>` (decision 38), and
the caller no longer holds its descriptor. Ruled by the user: both
routes, each taking the same three tiers as `SocketSetup`.

- **`AcceptSetup` (built), `ConnectSetup` (planned).** `AcceptSetup` is
  carried by `SyscallOp::Accept` (`Option<&'fd AcceptSetup>`, copied at
  submission) and `Engine::submit_accept_stream` (`Option<AcceptSetup>`),
  and applied to each accepted socket before its completion or stream
  event reports it, so no other operation sees it unconfigured. On failure,
  the accepted socket is closed (`FailureEffect::NoEffect` on the caller's
  side; the peer saw a connection open and close). `ConnectSetup` remains
  planned on `Connect`.
- **`OpenSetup` (built).** `SyscallOp::OpenAt` carries `setup: OpenSetup`
  (`CacheMode::{Cached, Direct}`) for unbuffered direct opens (`O_DIRECT`
  on Linux/FreeBSD/DragonFly, `F_NOCACHE` on Apple,
  `FILE_FLAG_NO_BUFFERING` on Windows).
- **`SetOption`.** A new `SyscallOpKind` on a registered socket or file,
  for options that change later (pacing, low-water marks, keepalive).
  As a kind it gets its row in `OP_BACKEND_TABLE`, its cells in
  `src/coverage.rs` and `docs/coverage.md`; most backends run it
  `Inline` (a `setsockopt` does not block), io_uring may use
  `SOCKET_URING_OP_SETSOCKOPT` where its probe reports it. Engine-set
  options stay out of its type, as out of every tier.
- **Accepted sockets.** Which options an accepted socket inherits from
  its listener differs per system (research, under "Open questions");
  `AcceptSetup` sets what the caller names regardless.

**Source** says how the option's existence was checked here: `libc`
0.2.191, `rustix` 1.1.6, `socket2` 0.6.5 or `windows-sys` 0.61.2 (its
definition in that crate's source, for that system), or *unverified*
(from documentation; to be checked before it becomes a field). "Not in
libc" (and "—" in the tables of other areas) means only that the
crates checked lack it; the system may not. Tier
placement is provisional until every cell of a row is settled: a row
with a "not in libc" cell may still move between tiers. Behaviour beyond existence is
verified by the tests that come with each field (AGENTS §9).

## Sockets

### Tier 1: most systems

| Option (result) | Linux | FreeBSD | DragonFly | macOS | Windows | Source |
|---|---|---|---|---|---|---|
| `ReuseMode::RestartSafe` | `SO_REUSEADDR` | same | same | same | `SO_EXCLUSIVEADDRUSE` | rustix, windows-sys |
| `ReuseMode::SharedPort` (shared *and* spread) | `SO_REUSEPORT` | `SO_REUSEPORT_LB` | `SO_REUSEPORT` | `Unsupported` | shared `AcceptEx` listener | rustix (decision 42) |
| No delay | `TCP_NODELAY` | same | same | same | same | rustix |
| Keepalive (idle, interval, count) | `SO_KEEPALIVE`, `TCP_KEEPIDLE`/`INTVL`/`CNT` | same | same | `TCP_KEEPALIVE` for idle | `TCP_KEEPIDLE` etc. | rustix, libc, windows-sys |
| Linger | `SO_LINGER` | same | same | same | same | rustix, windows-sys |
| Buffer sizes | `SO_RCVBUF`, `SO_SNDBUF` | same | same | same | same | rustix |
| IPv6 only | `IPV6_V6ONLY` | same | same | same | same | rustix, windows-sys |
| Hop limit, traffic class | `IP_TTL`, `IP_TOS`, `IPV6_UNICAST_HOPS`, `IPV6_TCLASS` | same | same | same | same | rustix, windows-sys (rustix leaves the traffic class out on Windows; whether Windows honours it is *unverified*) |
| Broadcast, multicast membership, loop, TTL | `SO_BROADCAST`, `IP_ADD_MEMBERSHIP`, … | same | same | same | same | rustix, windows-sys |
| Fast open | `TCP_FASTOPEN` | same | not in libc | `TCP_FASTOPEN` | `TCP_FASTOPEN` | libc, windows-sys; semantics differ per system (server queue length vs client flag): *unverified* |
| Packet timestamps | `SO_TIMESTAMPING` | *unverified* | *unverified* | *unverified* | `SIO_TIMESTAMPING` | libc (`linux_uapi`), windows-sys; one result only if the two report the same clocks: *unverified* |
| UDP send segmentation (GSO/USO) | `UDP_SEGMENT` | not in libc | not in libc | not in libc | `UDP_SEND_MSG_SIZE` | libc, windows-sys |
| UDP receive coalescing (GRO/URO) | `UDP_GRO` | not in libc | not in libc | not in libc | `UDP_RECV_MAX_COALESCED_SIZE` | libc, windows-sys |
| `AF_UNIX` peer credentials (read-back) | `SO_PEERCRED` | `LOCAL_PEERCRED` | `LOCAL_PEERCRED` | `LOCAL_PEERCRED` | `SIO_AF_UNIX_GETPEERPID` | *unverified* |

The two UDP rows feed planned `NetOp` work (Build order 13), which needs
the segment size in each completion, so they are tier 1 and engine
features at once.

### Tier 2: Unix

| Option (result) | Linux | FreeBSD | DragonFly | macOS | Source |
|---|---|---|---|---|---|
| Accept once data arrived | `TCP_DEFER_ACCEPT` | `SO_ACCEPTFILTER` (`dataready`) | `SO_ACCEPTFILTER` | not in libc | libc |
| Congestion control by name | `TCP_CONGESTION` | same | not in libc | not in libc | rustix, libc |
| Unsent-data low-water mark | `TCP_NOTSENT_LOWAT` | not in libc | not in libc | `TCP_NOTSENT_LOWAT` *unverified* | libc (Linux) |
| Receive low-water mark | `SO_RCVLOWAT` | same | same | same | libc |
| Maximum segment size | `TCP_MAXSEG` | same | same | same | libc |
| Bind to an address not (yet) local | `IP_FREEBIND`, `IP_TRANSPARENT` | `IP_BINDANY` | not in libc | not in libc | libc |
| Received-on address | `IP_PKTINFO` | `IP_RECVDSTADDR` | `IP_RECVDSTADDR` | `IP_PKTINFO` | libc |
| `AF_UNIX` credential passing | `SO_PASSCRED` | `LOCAL_CREDS` | `LOCAL_CREDS` | — | *unverified* |
| `AF_CAN` raw filters & loopback | `CAN_RAW_FILTER`, `CAN_RAW_ERR_FILTER`, `CAN_RAW_LOOPBACK`, `CAN_RAW_RECV_OWN_MSGS` | — | — | — (limited NetBSD) | *unverified* |

### Tier 2: Windows

| Option | Purpose | Source |
|---|---|---|
| `TCP_FAIL_CONNECT_ON_ICMP_ERROR`, `TCP_ICMP_ERROR_INFO` | Fail a connect on ICMP unreachable instead of retrying | windows-sys |
| `SIO_TCP_SET_ACK_FREQUENCY` | Delayed-ACK frequency | windows-sys |
| `SO_RANDOMIZE_PORT`, `SO_REUSE_UNICASTPORT`, `SO_PORT_SCALABILITY` | Outbound port allocation | windows-sys |
| `SIO_CPU_AFFINITY`, `SIO_QUERY_RSS_PROCESSOR_INFO` | Receive-side scaling: associate a socket with a processor (a different result from Linux's `SO_INCOMING_CPU`, which picks a listener of a group) | windows-sys |
| `TCP_TIMESTAMPS` | TCP timestamp option | windows-sys |
| `SIO_LOOPBACK_FAST_PATH` | Loopback fast path; deprecated by Microsoft *unverified* | windows-sys |
| `SIO_KEEPALIVE_VALS` | Older route for keepalive timing (tier 1 uses `TCP_KEEPIDLE` where present) | windows-sys |
| `AF_BTH`: `SO_BTH_AUTHENTICATE`, `SO_BTH_ENCRYPT`, `SO_BTH_MTU` | Bluetooth RFCOMM authentication, encryption and MTU negotiation | *unverified* |
| `AF_HYPERV`: `HVSOCKET_CONNECT_TIMEOUT`, `HVSOCKET_CONNECTED_SUSPEND` | Hyper-V socket connect timeout and VM suspend behaviour | *unverified* |

### Tier 3: one system

**Linux**

| Option | Purpose | Source |
|---|---|---|
| `Steering::IncomingCpu` | `SO_INCOMING_CPU`: prefer the listener on the CPU that took the packet | rustix |
| `Steering::Classic(program)` | `SO_ATTACH_REUSEPORT_CBPF`: a classic BPF program picks the listener | libc (`linux_uapi`) |
| `Steering::Program(..)` | `SO_ATTACH_REUSEPORT_EBPF` with a `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY`, and the least-loaded mode below | libc (`linux_uapi`) |
| Busy polling | `SO_BUSY_POLL`, `SO_PREFER_BUSY_POLL`, `SO_BUSY_POLL_BUDGET`; `SO_INCOMING_NAPI_ID` read back | libc (`linux_uapi`) |
| Pacing | `SO_MAX_PACING_RATE`, `SO_TXTIME` | libc (`linux_uapi`), rustix |
| Routing marks | `SO_MARK`, `SO_PRIORITY`, `SO_BINDTODEVICE` | libc (`linux_uapi`) |
| TCP timing | `TCP_QUICKACK`, `TCP_USER_TIMEOUT`, `TCP_THIN_LINEAR_TIMEOUTS`, `TCP_CORK` | libc |
| `AF_PACKET` options | `PACKET_ADD_MEMBERSHIP`, `PACKET_DROP_MEMBERSHIP`, `PACKET_VERSION`, `PACKET_QDISC_BYPASS`, `PACKET_LOSS`, `PACKET_TIMESTAMP`, `PACKET_FANOUT`, `PACKET_AUXDATA` | *unverified* |
| `AF_XDP` options | Non-ring policy options (UMEM/fill/completion/RX/TX ring `setsockopt`s stay engine-owned) | *unverified* |
| `AF_CAN` Linux extensions | `CAN_RAW_FD_FRAMES`, `CAN_RAW_XL_FRAMES`, `CAN_RAW_JOIN_FILTERS`, `CAN_ISOTP_*`, `SO_J1939_*` | *unverified* |
| `AF_NETLINK` options | `NETLINK_ADD_MEMBERSHIP`, `NETLINK_DROP_MEMBERSHIP`, `NETLINK_PKTINFO`, `NETLINK_EXT_ACK`, `NETLINK_CAP_ACK`, `NETLINK_GET_STRICT_CHK`, `NETLINK_NO_ENOBUFS` | *unverified* |
| `AF_VSOCK` options | `SO_VM_SOCKETS_BUFFER_SIZE`, `SO_VM_SOCKETS_BUFFER_MIN_SIZE`, `SO_VM_SOCKETS_BUFFER_MAX_SIZE`, `SO_VM_SOCKETS_CONNECT_TIMEOUT` | *unverified* |
| `AF_BLUETOOTH` options | `BT_SECURITY`, `BT_DEFER_SETUP`, `BT_RCVMTU`, `BT_SNDMTU`, `L2CAP_OPTIONS` | *unverified* |
| `AF_IEEE802154` options | `WPAN_WANTACK`, `WPAN_SECURITY`, `WPAN_SECURITY_LEVEL` | *unverified* |
| `AF_TIPC` options | `TIPC_IMPORTANCE`, `TIPC_DEST_DROPPABLE`, `TIPC_CONN_TIMEOUT` | *unverified* |
| `AF_ALG` options | `ALG_SET_KEY`, `ALG_SET_AEAD_AUTHSIZE` | *unverified* |

**FreeBSD**

| Option | Purpose | Source |
|---|---|---|
| `SO_REUSEPORT_LB` | Route of `SharedPort` | libc |
| `TCP_FUNCTION_BLK` | Choose the TCP stack (e.g. RACK, BBR) | libc |
| `SO_SETFIB` | Routing table | libc |
| `SO_USER_COOKIE` | Tag for packet filters | libc |
| `AF_BLUETOOTH` options | `SO_L2CAP_*`, `SO_RFCOMM_*` | *unverified* |
| `AF_VSOCK` (guest) options | Guest socket options | *unverified* |

**DragonFly:** `SO_REUSEPORT` is the route of `SharedPort` (decision 42);
no option of its own catalogued yet.

**macOS**

| Option | Purpose | Source |
|---|---|---|
| `TCP_CONNECTIONTIMEOUT` | Connect timeout | *unverified* |
| `SO_NET_SERVICE_TYPE` | Service class | *unverified* |
| `AF_SYSTEM` options | `SYSPROTO_CONTROL` control-socket setup | *unverified* |
| `AF_NDRV` options | `NDRV_SETDMXSPEC` demux filter setup | *unverified* |
| `AF_VSOCK` options | Host/guest vsock options | *unverified* |

### Least-loaded steering (Linux, eBPF)

The result: a new connection goes to the shard with the fewest active
connections. The split, as ruled by the user:

- **The caller loads.** An `SK_REUSEPORT` program (aya, libbpf) and two
  maps: a `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY` with one slot per shard, and
  a `BPF_MAP_TYPE_ARRAY` created with `BPF_F_MMAPABLE` holding one
  counter per shard. The program reads the counters and selects the
  least-loaded slot with `bpf_sk_select_reuseport`. The descriptors go
  into the listener's setup with the shard's index. Charon loads no BPF.
- **Charon inserts the listener.** Ruled by the user. Once the listener
  listens, before its first accept, each engine puts it into its shard's
  slot of the socket array: `bpf(BPF_MAP_UPDATE_ELEM)` with the map's
  descriptor, the slot index and the listener's descriptor. This is
  charon's only `bpf(2)` call. rustix has no `bpf(2)`, and libc has the
  system call number (`SYS_bpf`) but not `union bpf_attr` or the
  command numbers, so the call goes through `libc::syscall` with a
  `#[repr(C)]` layout mirroring the map-element part of
  `include/uapi/linux/bpf.h` (AGENTS §9, §10, §12 gain the entry when it
  is written).
- **Charon publishes.** At setup, each engine checks the maps' type, key
  and value sizes, entry count and flags (checked once, at the
  boundary; `/proc/self/fdinfo/<fd>` shows them, no `bpf(2)` needed),
  and maps its counter slot (a plain `mmap` of the map's descriptor).
  It then stores its active-connection count there on every accept
  and close: a plain atomic store into memory the kernel shares, no
  system call per change. The kernel is the other party, so the atomic
  is `core::sync::atomic` (AGENTS §11), and `Relaxed` suffices: the count
  is a hint, and a stale one only places one connection less well.
- **Refusal.** The insert may be refused to a process without
  `CAP_BPF` while `kernel.unprivileged_bpf_disabled` is set (2 on the
  machine these notes were written on; which kernels refuse which
  commands is recalled, *unverified*). The setup then fails with
  `PermissionDenied` and the listener is closed before any connection
  reaches it, so the effect is `NoEffect`; charon neither retries nor
  falls back to the hash, since the caller named the program. The test
  pins both sides: insert with the privilege, refusal without.
- **Fallback.** No program: `SharedPort`'s hash, plus pausing a shard's
  `AcceptMultishot` at high water ("Multishot ops" in
  `docs/architecture.md`).

Notes. The kernel may require the socket to be listening (hashed)
before it accepts it into the array (*unverified*), hence the insert
after `Listen`. Not chosen: a socket-filter program attached with
`SO_ATTACH_REUSEPORT_EBPF` that returns an index into the group needs no
socket array and no `bpf(2)` call, but depends on the order the
listeners joined. Whether a program also uses
`BPF_SK_REUSEPORT_SELECT_OR_MIGRATE` (Linux 5.14) for closing listeners
is left to the caller's program.

## Other areas

Same three tiers, each on the setup of the operation that creates or
changes the resource. Candidates only; each becomes a field when the
operation it belongs to is built.

### Opening files (`OpenAt`)

| Result | Linux | FreeBSD | macOS | Windows | Tier | Source |
|---|---|---|---|---|---|---|
| Bypass the page cache | `O_DIRECT` | `O_DIRECT` | `F_NOCACHE` (after open) | `FILE_FLAG_NO_BUFFERING` | 1 | libc, windows-sys |
| Write through | `O_DSYNC` | `O_DSYNC` | `O_DSYNC` | `FILE_FLAG_WRITE_THROUGH` | 1 | libc, windows-sys |
| Resolve beneath a directory | `openat2` `RESOLVE_BENEATH` | `O_RESOLVE_BENEATH` | *unverified* | — | 2 (Unix) | libc |
| Unnamed temporary file | `O_TMPFILE` | — | — | — | 3 | libc |
| Open by descriptor alone | — | `O_EMPTY_PATH` | — | — | 3 | libc |

Bypassing the page cache (`OpenSetup::direct()`, `CacheMode::Direct`;
implemented across `src/options.md`/options & `src/direct.rs`) uses
`O_DIRECT` on Linux, FreeBSD, and DragonFly, `fcntl(F_NOCACHE, 1)` immediately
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
| Read-ahead advice | `posix_fadvise`, `readahead` | `posix_fadvise`, `F_RDAHEAD` | `F_RDADVISE`, `F_RDAHEAD` | `FILE_FLAG_SEQUENTIAL_SCAN` / `RANDOM_ACCESS` at open | 1 | libc; Windows *unverified* |
| Preallocate | `fallocate`, `posix_fallocate` | `posix_fallocate` | `F_PREALLOCATE` | `FileAllocationInfo` | 1 | libc; Windows *unverified* |
| Deallocate a range in place | `FALLOC_FL_PUNCH_HOLE` with `FALLOC_FL_KEEP_SIZE` | — | `F_PUNCHHOLE` | — | 1 | libc |
| Clone or copy extents | `FICLONE`, `copy_file_range` | `copy_file_range` | `clonefile`, `fcopyfile` | `FSCTL_DUPLICATE_EXTENTS_TO_FILE` | 1 (decision 39, `Transfer`) | libc, windows-sys |

Charon uses `F_PUNCHHOLE` for `Fallocate(PunchHole)` on Apple systems.
The file system checks alignment and keeps the file's logical length.
[Apple's `fcntl` manual](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/man/man2/fcntl.2).

### Memory (`Reservation`, `VmCommit`, `MemMap`, `Slab`)

| Result | Linux | FreeBSD | macOS | Windows | Tier | Source |
|---|---|---|---|---|---|---|
| Large pages | `MAP_HUGETLB`, `MADV_HUGEPAGE` | `MAP_ALIGNED_SUPER` | *unverified* | `MEM_LARGE_PAGES` (needs `SeLockMemoryPrivilege`) | 1 | libc, windows-sys |
| Populate now | `MAP_POPULATE`, `MADV_POPULATE_*` | `MAP_PREFAULT_READ` | — | `PrefetchVirtualMemory` *unverified* | 1 | libc |
| Leave out of core dumps | `MADV_DONTDUMP` | `MAP_NOCORE` | — | — | 2 (Unix) | libc |
| Free lazily | `MADV_FREE` | same | same | `MEM_RESET` *unverified* | 1 | libc |
| Executable JIT memory | — | — | `MAP_JIT` | — | 3 | libc |

### Engine and backends (`Config`)

Mechanism choices, so tier 3 or 2, and planned only behind measurements
(AGENTS §15, "measure before optimising"): io_uring setup flags
(`IORING_SETUP_SQPOLL`, `COOP_TASKRUN`, `DEFER_TASKRUN`,
`SINGLE_ISSUER`), each a `Config` field under `cfg(target_os = "linux")`.
IOCP's `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` is engine-owned.

### Processes (no operation yet)

Linux `pidfd` and `clone3` (`CLONE_INTO_CGROUP`), FreeBSD `pdfork`,
Windows job objects (`PROC_THREAD_ATTRIBUTE_JOB_LIST`, windows-sys). They
are tier 3 and tier 2 mechanisms for one result, a child process the
engine can wait on, and wait for a spawn operation.

## Raw controls

Decision 44. On a socket or file charon holds, the caller has no
descriptor, so the raw controls are operations behind opt-ins
(AGENTS §18). Planned; until built, each is `Unsupported`.

| Operation | Tier | Gate | Why |
|---|---|---|---|
| `RawIoctl` | T3 | `unsafe`, `charon_hazmat`, `charon::hazmat` | The driver defines what the argument means, outside charon's view; unverified claim: it touches only the memory the request names, and keeps no pointer |
| `RawUringCmd` (`IORING_OP_URING_CMD`) | T3 | as `RawIoctl`; io_uring only | Same claim, asynchronous: an attached buffer stays engine-owned until the terminal completion; unverified claim: the driver touches only the memory the command names, and none after it completes |
| `RawFcntl`, command in charon's table | T2 | `unsafe fn` | The command set is closed per system; the table gives each pointer argument's size, checked at submit (Kani over the table); the caller vouches the memory is valid for the call |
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
  never run `Inline`; they reach the pool only behind the P8 flag.

What a raw control reaches on several systems is a typed, safe
operation or setup instead, in the tiers above:

| Result | Linux | FreeBSD | macOS | Windows | Tier | Source |
|---|---|---|---|---|---|---|
| Bytes waiting to be read | `FIONREAD`, `SOCKET_URING_OP_SIOCINQ` | `FIONREAD` | `FIONREAD` | `FIONREAD` | 1 | libc, linux-raw-sys, windows-sys |
| Bytes not yet sent | `SIOCOUTQ` (`TIOCOUTQ`), `SOCKET_URING_OP_SIOCOUTQ` | `FIONWRITE` | `SO_NWRITE` | — | 2 (Unix) | libc (`TIOCOUTQ`, `FIONWRITE`), linux-raw-sys; `SO_NWRITE` *unverified* |
| On stable storage | `fsync` | `fsync` | `F_FULLFSYNC` | `FlushFileBuffers` | 1 (`Sync`, "Durability") | libc |
| Clone extents, no copy | `FICLONE`, `FICLONERANGE` | — | `fclonefileat` (whole file) | `FSCTL_DUPLICATE_EXTENTS_TO_FILE` (ReFS) | 1; `Unsupported` where the file system refuses, a copy only behind the P10 flag | libc, linux-raw-sys, windows-sys |
| Block device size | `BLKGETSIZE64` | `DIOCGMEDIASIZE` | `DKIOCGETBLOCKCOUNT` × `DKIOCGETBLOCKSIZE` | `IOCTL_DISK_GET_LENGTH_INFO` | 1 | linux-raw-sys, windows-sys; FreeBSD, macOS *unverified* |
| Preallocate | `fallocate` | `posix_fallocate` | `F_PREALLOCATE` | `FileAllocationInfo` | 1 ("Access advice and allocation") | libc; Windows *unverified* |
| Pipe buffer size | `F_SETPIPE_SZ` | — | — | — | 3 | libc |

FreeBSD's `copy_file_range` may share blocks on ZFS (block cloning) but
does not promise it, so it is a copy route (decision 39), not a clone.

## Open questions

- **Accepted sockets.** Which options a socket accepted from a listener
  inherits differs per system; to be researched per option before
  `AcceptSetup` documents what it adds to the inherited set.
- **Verification.** Every *unverified* entry is checked against the
  system's headers or documentation before it becomes a field; existence
  says nothing of behaviour, which each field's tests pin.
