# Remaining syscall and legacy backend coverage

Close remaining operation and backend inventory gaps on the supported primaries. Use the current coverage catalogue as the inventory and keep native route claims tied to tests.

## Legacy and niche backend findings and required quirks

| Backend | Target | Completion mechanism | Quirk / opt-in requirement | Recommendation |
|---|---|---|---|---|
| `PosixAio` | Linux (glibc), Unix without a kernel AIO driver | `aio_read`/`aio_write` with `SIGEV_SIGNAL` (on Linux, `signalfd` can read `CompletionCookie` from `ssi_ptr`/`ssi_int`) | **Planned T1 quirk (P8/§8):** glibc POSIX AIO runs on a process-global userspace thread pool whose worker lifetime and queue teardown Charon cannot bound; `epoll` cannot watch `aiocb` directly. | Prefer `LinuxLibaio` (`IOCB_FLAG_RESFD` + `eventfd`) or Charon's scoped `BlockingPool`; keep `PosixAio` refused by default on Linux. FreeBSD (`SIGEV_KEVENT`, #34) and NetBSD (a claimed real-time signal, #52) use `BsdKernelAio` instead. |
| `DarwinPosixAio` | macOS 26 and later | `SIGEV_KEVENT`: XNU posts `EVFILT_AIO` to a separate kqueue that the primary watches (#51). Earlier XNU refuses `SIGEV_KEVENT` with `EINVAL` | **Planned T1 quirk (P6/P10) for macOS before 26:** the only notification left is `SIGEV_SIGNAL`. macOS has no `SIGRTMIN..SIGRTMAX`; bridging via `EVFILT_SIGNAL` drops `siginfo_t`/cookie (requiring full `aio_error` scans), collides with caller `SignalWait`, hits Q2 (`sigpending`/`sigwait` race), and faces tight `kern.aioprocmax`/`kern.aiothreads` limits. | Use the `SIGEV_KEVENT` driver from #51 on macOS 26 and later. Before 26, file I/O stays on `BlockingPool`; the signal fallback is planned in `docs/darwin-file-io.md`. |
| `PosixSigio` | Linux (primary-only) | `O_ASYNC` + `F_SETOWN_EX(F_OWNER_TID)` + `F_SETSIG(rt_sig)` + existing `signalfd` (`ssi_fd`, `ssi_band`) | **Planned T1 quirks (P8/P10):** (1) requires a caller-reserved RT signal + `SIGIO` blocked on every thread via `ProcessControlBlock`; (2) `RLIMIT_SIGPENDING` overflow drops `(ssi_fd, ssi_band)` to coalesced `SIGIO`, requiring a full nonblocking sweep fallback; (3) `O_ASYNC`/`F_SETOWN_EX`/`F_SETSIG` mutate the shared open file description (registered fds only; affects `dup()`s). Do **not** run as secondary under `io_uring` (hits `APOLL_MAX_RETRY = 128` signalfd quirk) or `epoll`. | Viable only as an opt-in primary-only Linux compatibility backend. |
| `PosixSigio` | macOS, FreeBSD, other BSD | `O_ASYNC` + `SIGIO` (no `signalfd`, no `F_SETSIG`, no `si_fd`) | Blind process-wide wakeup bell requiring a full `poll()` sweep on every signal plus process-wide `SIGIO` masking. | Absent / refused in favor of `kqueue` or `PosixPoll`. |
| `DarwinDispatchIo` | macOS / Apple | `libdispatch` `dispatch_io` callback posting `EVFILT_USER` to primary `kqueue` | Must bound cancellation and callback teardown before releasing engine buffers (P1/§8). | Candidate for macOS before 26, where `DarwinPosixAio` stays inactive. |
| `WinApc`, `WinEventWait` | Windows | Alertable waits (`SleepEx`/`WaitForSingleObjectEx`) and `WaitForMultipleObjects` (`MAXIMUM_WAIT_OBJECTS = 64`) | `WinApc` requires alertable engine-thread waits; `WinEventWait` caps wait fan-out at 64 handles per wait. | Document target limits and keep primary-only/fallback status explicit. |
| `PosixPoll`, `PosixSelect` | Portable Unix | `poll(2)` / `select(2)` (`FD_SETSIZE` cap on `select`) | `PosixSelect` rejects descriptors `>= FD_SETSIZE` (`InvalidInput`); O(n) readiness scan per wait. | Portable primary-only fallbacks for targets without `epoll`/`kqueue`/`event ports`. |

A legacy backend that runs beside a primary follows the secondary wakeup
protocol in [engine and routing](../architecture.md#engine-and-routing):
it binds only its wakeup to the primary, and the engine drains its own queue.

- **`PosixAio` (glibc):** `SIGEV_THREAD` lets the notification thread post through the primary's `Notifier` without reserving a signal. The thread lifetime is the C library's, so the P8 quirk above still applies.
- **`DarwinDispatchIo`:** the `dispatch_io` handler posts through the primary's `EVFILT_USER` `Notifier`, then the engine drains the handler queue.
- **`WinApc`:** completion routines run on the engine thread during an alertable `GetQueuedCompletionStatusEx`, so an IOCP engine can host it without a cross-thread wakeup. This is an alternative to the primary-only status above.
- **`WinEventWait`:** bridging each event with `CreateThreadpoolWait` to a coalesced `PostQueuedCompletionStatus`, as Windows `IoRing` does, removes the 64-handle limit beside IOCP.

## Implementation and acceptance

- [ ] Stage storage and filesystem slices by target. Cover Windows path and file operations, sync, allocation and watches, Linux watches and fixed-buffer reporting, and remaining supported transfer cells. FreeBSD file copy and kqueue vnode watches have shipped.
- [ ] Stage independent process, wait and notification surfaces from the catalogue. Define operand and failure contracts before activating any route, including the presently catalogued but unsubmittable operations.
- [ ] Inventory Windows APC/event waits, Darwin Dispatch I/O and POSIX AIO, and portable poll/select/SIGIO. For each mechanism, record its target, native fixture, required T1 quirks (including libc global thread pools and signal reservations) and planned, refused or absent status. Open smaller implementation slices as the mechanism contracts are established.
- [ ] Audit planned opt-ins and capability queries against each inventory entry and test new coverage rows on the applicable native primaries. Track work claimed by other plans by reference.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Coverage](../coverage.md) · [Options](../options.md) · [Quirks](../quirks.md) · [Secondary backends](../architecture.md#engine-and-routing)
