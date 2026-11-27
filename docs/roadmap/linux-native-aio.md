# Linux native AIO for direct file I/O

Probe Linux native AIO (`io_setup`/`io_submit`/`io_getevents`) as an isolated first niche backend. Start with registered `O_DIRECT` files, explicit offsets and one read/write pair.

## Completion integration and quirks

- **Primary coexistence (`IOCB_FLAG_RESFD` + `eventfd`):** Bind `aio_resfd` to the primary's existing `Notifier::EventFd` (or a dedicated watched `eventfd`) so completions wake `epoll` or `io_uring` with zero extra threads and zero signal-queue pressure. Follow the reset-then-drain contract from [backend completion integration](backend-completion-integration.md): primary consumes/resets `eventfd`, then the engine drains `io_getevents(min_nr = 0)` until empty.
- **Why not Linux POSIX AIO (`aio_read`):** glibc POSIX AIO is a process-global userspace thread pool whose lifetime Charon cannot bound at teardown and which `epoll` cannot watch natively (see [coverage gaps](operation-coverage-gaps.md)).
- **Kernel constraints:** Account for `/proc/sys/fs/aio-max-nr` ring limits at probe time. Restrict default admission to verified `O_DIRECT` regular files because buffered files can block inside `io_submit` (P6); admitting buffered files would require a T1 opt-in.

## Implementation and acceptance

- [ ] Attempt setup on target and establish submission bounds, alignment, partial submit, `EAGAIN`, short completion and cancellation semantics for the chosen filesystems.
- [ ] Use preallocated slot state and retain descriptors and buffers until native completion. Choose primary ownership for the first slice and wire `IOCB_FLAG_RESFD` coexistence through PR #31.
- [ ] Run native aligned and misaligned fixtures, EOF, limits, saturation, cancellation races and teardown. Confirm unsupported combinations stay inactive and preserve existing `io_uring` and `epoll` routing.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Coverage](../coverage.md) · [Backend integration](backend-completion-integration.md)

[Linux AIO ABI](https://github.com/torvalds/linux/blob/master/include/uapi/linux/aio_abi.h)
