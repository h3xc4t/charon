# FreeBSD kernel AIO

Start with registered regular files and prove their completion and cancellation route before widening descriptor kinds. Reuse the native FreeBSD fixtures from PR #18.

## Implementation and acceptance

- [ ] Probe read/write admission, AIO limits, available kqueue notification and cancellation on UFS and ZFS. Record the conditions under which submission and teardown remain bounded.
- [ ] Define per-slot native request and status ownership, select the wait integration, and pin result retrieval and cleanup exactly once.
- [ ] Verify explicit offsets, EOF, bad and stale registrations, full queues, cancellation, file-size limits and teardown. Update FreeBSD rows only for the filesystem and descriptor classes validated.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Coverage](../coverage.md)

[FreeBSD aio_read](https://man.freebsd.org/cgi/man.cgi?query=aio_read&sektion=2)
