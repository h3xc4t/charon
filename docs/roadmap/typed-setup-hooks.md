# Typed setup and listener steering

Typed setup applies options to resources the engine owns, at the phase
that creates or changes them. The [option catalogue](../options.md) lists
each flag and value, [coverage](../coverage.md) classifies each route and
[architecture](../architecture.md#transfers-and-platform-operations) describes the reuseport
registration.

## Routes

| Phase | Route | Limits |
|---|---|---|
| `SocketSetup` at creation | Unix `Inline` and Windows IPv4/IPv6 TCP `Inline` apply common and platform fields before exposing the socket. | Linux `Steering::Ebpf` refuses a socket array or load map; `Engine::register_reuseport_listener` takes them. Windows creates IP TCP streams only. Non-IP family options belong to the [socket-family plan](typed-socket-families.md). |
| `AcceptSetup` after accepting | Single-shot and streaming accepts apply the requested fields to the new descriptor before reporting it. A failed setup closes that descriptor. | Kernel inheritance is checked per option before it becomes a guarantee. DragonFly declares an empty system tier. |
| `ConnectSetup` before connecting | Linux, Windows, FreeBSD, DragonFly and Apple systems admit a registered IPv4 or IPv6 TCP stream for `NODELAY`, `KEEPALIVE` and `KeepAlive` parameters. | Every other field is refused, including all family and system fields. |
| `ConnectSetup` after connecting | The same systems apply the admitted subset before reporting success. | A native setup failure keeps the connection and reports an uncertain effect. |
| `SetOption` | `Inline` changes `TCP_NODELAY` on a registered TCP stream on the same systems. | Other options are refused. |

Admission inspects the socket without changing it. Linux and FreeBSD read
`SO_DOMAIN`, `SO_TYPE` and `SO_PROTOCOL`. Windows reads
`SO_PROTOCOL_INFOW`. DragonFly and XNU have no `SO_PROTOCOL`: they take
the family from `getsockname`, check `SO_TYPE` and read `TCP_NODELAY`,
which only TCP answers. The
[XNU](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/netinet/tcp_usrreq.c)
and [DragonFly](https://github.com/DragonFlyBSD/DragonFlyBSD/blob/master/sys/netinet/tcp_usrreq.c)
TCP implementations answer that read without side effects.

## Evidence

Connect setup and `SetOption` tests cover success over IPv4 and IPv6,
admission refusal of datagram, Unix stream, borrowed and stale targets,
cancellation, post-connect failure and graph ordering. They pass natively
on Linux, macOS, FreeBSD and Windows Server 2025 x64
(`tests/kernel/windows/engine/tcp_setup.rs`). DragonFly and iOS pass
cross-target Clippy; tvOS, watchOS and visionOS are not compiled. Unix
accepted-socket inheritance of `SO_KEEPALIVE`, an explicit `TCP_NODELAY`
override and closure on setup failure are pinned in
`tests/kernel/unix/engine.rs`.

Reuseport fixtures need Linux BPF privileges:

```sh
cargo test --lib reuseport -- --ignored
```

They validate map metadata through the descriptor for both value widths,
refuse occupied shards, release a shard on final close, publish shards
through registration, steer with a loaded `SK_REUSEPORT` selector and
publish each shard's connection count
(`tests/kernel/linux/options/sockets.rs`). All pass as root on Linux 6.1
x86_64 with epoll and io_uring. [PR #42](https://github.com/h3xc4t/charon/pull/42)
tracks the remaining native runs.
