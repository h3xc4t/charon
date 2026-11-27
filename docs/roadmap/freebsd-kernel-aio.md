# FreeBSD kernel AIO

Start with registered regular files and prove their completion and cancellation route before widening descriptor kinds. Reuse the native FreeBSD fixtures from PR #18.

## Completion integration and quirks

- **Native kqueue integration (`SIGEV_KEVENT`):** Unlike macOS (where XNU lacks `EVFILT_AIO`) and Linux (where glibc POSIX AIO uses userspace threads), FreeBSD kernel AIO posts `EVFILT_AIO` completions directly into the primary `kqueue` fd via `aio_sigevent.sigev_notify_kqueue` with the operation's `CompletionCookie` in `sigev_value` (the pattern used by `mio-aio`). No secondary wait fd or wakeup reset race is needed when `kqueue` is the primary.
- **Result retrieval and cancellation:** Call `aio_return` exactly once per completed `aiocb`. When `aio_cancel` returns `AIO_NOTCANCELED`, retain the `aiocb`, descriptor, and buffer until `EVFILT_AIO` delivers terminal completion (P1, `AGENTS.md` §8).
- **Kernel limits and unsafe operations:** Probe `vfs.aio.max_aio_queue_per_proc` and `vfs.aio.max_aio_per_proc` at startup; keep unsafe/unbounded operations behind `vfs.aio.enable_unsafe` refused by default.

## Implementation and acceptance

- [ ] Probe read/write admission, AIO limits, `SIGEV_KEVENT` (`EVFILT_AIO`) notification and cancellation on UFS and ZFS. Record the conditions under which submission and teardown remain bounded.
- [ ] Define per-slot native `aiocb` and status ownership, wire `EVFILT_AIO` into the primary `kqueue` driver, and pin `aio_return` retrieval and cleanup exactly once.
- [ ] Verify explicit offsets, EOF, bad and stale registrations, full queues, cancellation (`AIO_CANCELED` and `AIO_NOTCANCELED`), file-size limits and teardown. Update FreeBSD rows only for the filesystem and descriptor classes validated.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Coverage](../coverage.md) · [Backend integration](backend-completion-integration.md)

[FreeBSD aio_read](https://man.freebsd.org/cgi/man.cgi?query=aio_read&sektion=2)
