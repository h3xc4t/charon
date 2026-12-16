# Linux native AIO for direct file I/O

Plan Linux native AIO (`io_setup`/`io_submit`/`io_getevents`) as a registered
secondary backend. The first slice accepts only explicitly-offset
`ReadDirect` and `WriteDirect` operations on registered regular files opened
with `O_DIRECT`; block devices and vectored I/O remain out of scope. Activate
it only beside a working `io_uring` or `epoll` primary. It does not own a
blocking wait or start helper threads.

## Completion integration and quirks

- **Primary coexistence (`IOCB_FLAG_RESFD` + `eventfd`):** Set
  `IOCB_FLAG_RESFD` and `aio_resfd` to the primary's existing
  `Notifier::EventFd` on each `iocb`. The primary already watches this eventfd
  through `epoll` or `io_uring`. After the
  primary consumes the notification, the engine drains
  `io_getevents(min_nr = 0)` until empty before waiting again. Keep submission,
  cancellation and draining on the engine thread. Follow the
  [backend completion integration](backend-completion-integration.md)
  reset-then-drain contract.
- **Why not Linux POSIX AIO (`aio_read`):** glibc implements POSIX AIO with
  worker threads, whose process-global lifetime Charon cannot bound at
  teardown. It also has no native `epoll` completion descriptor. See
  [`aio(7)`](https://man7.org/linux/man-pages/man7/aio.7.html).
- **Kernel constraints:** Size the context no larger than the engine's
  effective capacity. Treat `io_setup` resource or system-limit failures as
  an unavailable backend; reading `/proc/sys/fs/aio-max-nr` does not reserve
  capacity. Admit only verified `O_DIRECT` regular files because buffered
  files can block inside `io_submit` (P6); buffered I/O would require a named
  T1 opt-in.

## Implementation and acceptance

- [ ] Probe `io_setup` on the target and establish context bounds, direct-I/O
  alignment, `io_submit` partial and `EAGAIN` behavior, short completions and
  cancellation races on supported filesystems.
- [ ] Validate regular-file type, `O_DIRECT` and `DirectAlign` at registration.
  Record unsupported files as declined by this secondary so existing routes
  remain available.
- [ ] Use preallocated per-slot state and retain descriptors and buffers until
  one terminal native completion. Wire `IOCB_FLAG_RESFD` through the
  registered path in [backend completion integration](backend-completion-integration.md).
- [ ] Run native aligned and misaligned fixtures, EOF, limits, saturation,
  cancellation races and teardown. Confirm unsupported combinations stay
  inactive and preserve existing `io_uring` and `epoll` routing.

Update architecture, coverage and quirks alongside the implemented route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Coverage](../coverage.md) · [Backend integration](backend-completion-integration.md)

[Linux AIO ABI](https://github.com/torvalds/linux/blob/master/include/uapi/linux/aio_abi.h)
