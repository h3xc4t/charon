# Cross-process handles and handle-backed buffers

Define SendHandles and RecvHandles on the typed message and descriptor ownership contracts. Begin with local Unix SCM_RIGHTS.

## Implementation and acceptance

- [x] Send one marker byte and a bounded list of copied Unix descriptors
  through Linux epoll, FreeBSD kqueue and macOS kqueue. Keep the originals
  open and return them after completion or cancellation.
- [x] Send and receive Unix descriptors through io_uring with per-slot
  storage. Verify atomic close-on-exec, linked completion, cancellation,
  transport retention and cleanup of automatically attached process descriptors.
- [x] Receive a marker and Unix descriptors through Linux epoll and FreeBSD
  kqueue with `MSG_CMSG_CLOEXEC`. Drain all delivered descriptors and
  close them on truncation. Verify macOS refuses before consuming the
  queued message.
- [x] Verify cleanup under `RLIMIT_NOFILE` on Linux and FreeBSD. Preserve
  the truncation receipt on Linux and the kernel error and uncertain
  effect on FreeBSD.
- [x] Verify the system-wide descriptor limit on a disposable kernel
  (`rights_at_system_file_limit`, Linux 6.1). `SO_PASSPIDFD` at that
  limit needs Linux 6.5 or later and remains unverified.
- [x] On macOS, add the T1 opt-in for setting `FD_CLOEXEC` after
  receipt (`Quirks::RECV_HANDLES_LATE_CLOEXEC`, Q13). Cross-checked for
  macOS; the native macOS run of both settings is pending.
- [ ] For Windows sockets, use `WSADuplicateSocketW` and create a fresh socket with `WSASocketW` and `WSA_FLAG_NO_HANDLE_INHERIT`.
- [ ] Gate Windows raw-handle adoption after `DuplicateHandle` behind a T2 unsafe API. The caller vouches that the peer freshly duplicated a valid handle into the receiver and transferred exclusive ownership of that handle value. Verify that peer identity and target PID checks accompany this obligation. Specify transport and rollback for both Windows routes. Test that the safe API refuses raw-handle adoption and that the T2 path closes the received duplicate exactly once.
- [x] Keep peer-writable bytes outside safe CPU views, and test two-process
  round trips, multiple handles, peer exit, truncation, cancellation,
  stale registration, a full descriptor table and no descriptor leaks on
  Linux io_uring and epoll. A peer's sealed memfd maps into a `ReadOnly`
  view; an unsealed one is refused intact
  (`a_peer_memfd_maps_read_only_only_when_sealed`).
- [ ] Take a typed `HandleSource` for peer-visible ranges, sending its
  descriptor with caller-framed `(offset, len)`.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Sockets](../sockets.md) · [Architecture](../architecture.md) · [Quirks](../quirks.md)

## Native Unix baseline

A one-byte message carried one pipe descriptor over both stream and
datagram socket pairs on Linux 6.8 arm64, FreeBSD 15.1 arm64 and macOS
27.2.1 arm64. The receiver could read from the pipe after the sender
closed its descriptor. Without a receive flag, the new descriptor lacked
`FD_CLOEXEC` even though the sender's descriptor had it set.

Linux and FreeBSD both set `FD_CLOEXEC` on receipt with
`MSG_CMSG_CLOEXEC`. macOS lacks the flag. The macOS probe set
`FD_CLOEXEC` successfully after receipt, which is the path the T1
opt-in must gate. This probe exercised one descriptor per message.
