# Remaining typed setup and listener steering

Complete typed setup for resources the engine owns. See the current
[option catalogue](../options.md) for individual flags and values.

## Route inventory

| Phase | Current route | Remaining fields or behavior |
|---|---|---|
| `SocketSetup` at creation | Unix `Inline` and Windows IPv4/IPv6 TCP `Inline` apply common and platform fields before exposing the socket. | Linux `Steering::Ebpf` refuses a socket array or load map. Windows creation is limited to IP TCP streams. Non-IP family options belong to the socket-family work. |
| `AcceptSetup` after accepting | Single-shot and streaming apply the requested fields to the new descriptor before reporting it. A failed setup closes that descriptor. | Check kernel inheritance per option when exposing a guarantee. DragonFly declares an empty system tier. |
| `ConnectSetup` before connecting | Linux, macOS and FreeBSD preflight a registered IPv4 or IPv6 TCP stream for `NODELAY`, `KEEPALIVE` and `KeepAlive` parameters. | These routes refuse every other field, including all family and system fields. Other Apple targets, DragonFly and NT refuse every nonempty setup. Audit phase-sensitive fields individually. |
| `ConnectSetup` after connecting | Linux, macOS and FreeBSD apply the admitted subset before reporting success. | A native setup failure retains the connection and reports an uncertain effect. Any new field needs rejection-before-connect and failure-after-connect fixtures. |

## Implementation and acceptance

- [x] Extend the registered TCP connect subset to FreeBSD. Exercise
  successful setup, preflight refusal, cancellation, post-connect
  failure, and graph dependencies on the FreeBSD kqueue route.
- [x] Extend registered TCP setup to macOS. Verify IPv4 and IPv6 option
  readback, rejection of datagram and Unix stream sockets, cancellation,
  post-connect failure, and graph dependencies. The
  [XNU TCP implementation](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/netinet/tcp_usrreq.c)
  handles the read-only admission probe.
- [x] Verify Unix accepted-socket inheritance for `SO_KEEPALIVE`, an
  explicit `TCP_NODELAY` override, and descriptor closure on setup
  failure. Track pending native runs in [PR #42](https://github.com/h3xc4t/charon/pull/42).
- [ ] For other Apple targets, DragonFly and NT, verify a side-effect-free check for
  registered IPv4 and IPv6 TCP stream sockets, then enable and test each
  supported route. Keep unsupported fields refused before connecting.
- [x] Run the reversible `TCP_NODELAY` update inline on registered TCP
  streams on Linux, macOS and FreeBSD. Cover both values, stale and
  incompatible targets, native error reporting, cancellation and graph
  ordering.
- [ ] Verify and add `SetOption` on NT, DragonFly and other Apple targets
  when their registered TCP admission checks are available. Audit later
  socket and file options individually before adding them.
- [x] Validate reuseport map metadata through the descriptor. Insert only
  into empty shards. Exercise both kernel value widths, collision refusal,
  and slot release on final close with two listeners on one port.
- [x] Publish a shard through `Engine::register_reuseport_listener`.
  Check capacity before publishing. On refusal return the listener.
  Keep membership tied to the kernel socket through unregister and close.
- [ ] Load an `SK_REUSEPORT` selector in an isolated Linux fixture.
  Register two listeners on one port and verify the program selects the
  published shard, then verify teardown and reuse. Run on epoll and io_uring.
- [ ] Define one writer per load-counter slot and the lifetime it counts.
  Accepted descriptors can leave the engine as owned values. Account for
  that ownership before publishing active counts, and verify cancellation
  and teardown for single-shot and streaming accepts.

Run `cargo test --lib reuseport_listener -- --ignored` and the matching
release command with Linux BPF map creation privileges. The fixture covers
both map widths and registers a listener on each Linux primary. Record
native runs in [PR #42](https://github.com/h3xc4t/charon/pull/42).

Update architecture, coverage and quirks alongside the route. Record
native execution separately from cross-target checks.

[Options](../options.md) · [Quirks](../quirks.md) · [Architecture](../architecture.md)
