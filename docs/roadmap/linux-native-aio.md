# Linux native AIO for direct file I/O

Probe Linux native AIO as an isolated first niche backend. Start with registered O_DIRECT files, explicit offsets and one read/write pair.

## Implementation and acceptance

- [ ] Attempt setup on target and establish submission bounds, alignment, partial submit, EAGAIN, short completion and cancellation semantics for the chosen filesystems.
- [ ] Use preallocated slot state and retain descriptors and buffers until native completion. Choose primary ownership for the first slice and document what would be required for coexistence.
- [ ] Run native aligned and misaligned fixtures, EOF, limits, saturation, cancellation races and teardown. Confirm unsupported combinations stay inactive and preserve existing io_uring and epoll routing.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Coverage](../coverage.md)

[Linux AIO ABI](https://github.com/torvalds/linux/blob/master/include/uapi/linux/aio_abi.h)
