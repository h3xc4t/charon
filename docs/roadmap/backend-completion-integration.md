# Backend completion and registration integration

The engine opens every built, enabled kernel backend it can bind at startup.
It stores them in two `heapless::Vec` collections. Both have capacity for
the largest kernel backend count across Linux, Windows, Darwin, BSD and
illumos/Solaris, including common Unix candidates.

| Group | Wakeup path |
| --- | --- |
| Registered | The primary wait target occupies index zero. Other drivers attach a kernel wake source to it, including paths through an fd, an event filter or a completion port. |
| Bridged | An independent blocking wait runs on a scoped thread and signals the primary target. This also applies to an independently waiting backend when it is the only kernel driver. Without a kernel multiplexer, the target uses the engine wake channel. |

A bridge publishes readiness before signaling. It owns its wait source.
The engine owns submission, cancellation, completion draining and all
in-flight resources. Drop interrupts each bridge and waits for it to
release its wait source before dropping its owning driver.

## Native bindings

Linux opens epoll alongside io_uring when both are enabled and pass startup.
The ring's existing internal `IORING_OP_POLL_ADD` watches the epoll fd, which
includes the shared eventfd and a timerfd for epoll deadlines. The ring
resets the eventfd. The engine then polls epoll without blocking. If io_uring
cannot open, epoll owns the wait and uses its own deadline as the wait timeout.

Linux native AIO is a registered secondary using `IOCB_FLAG_RESFD` for
registered regular `O_DIRECT` reads and writes. FreeBSD kernel AIO with
`EVFILT_AIO` remains planned as a registered path. Windows RIO queues a
notification through `RIO_IOCP_COMPLETION`. Windows IoRing exposes an event through
`SetIoRingCompletionEvent`, so a scoped bridge waits for that event and posts
a wakeup to IOCP. The owner drains IoRing to empty before waiting for another
empty-to-nonempty transition.
See [RIONotify](https://learn.microsoft.com/en-us/windows/win32/api/mswsock/nc-mswsock-lpfn_rionotify)
and [SetIoRingCompletionEvent](https://learn.microsoft.com/en-us/windows/win32/api/ioringapi/nf-ioringapi-setioringcompletionevent).

[Darwin POSIX AIO](darwin-file-io.md) can register a child kqueue on
macOS 26 and later. A reserved-signal fallback on older macOS and a GCD
callback can also wake kqueue without a separate Charon waiter.

## Ownership and routing

- `Flight::backend` identifies the sole cancellation target.
- `Lanes::offer_all` tries active candidates in priority order. A side-effect-free
  decline advances routing. A rejection, including `Busy`, returns the operation.
- `RegistrationNamespace` tracks per-backend descriptor registration and refusal
  independently of the primary attachment. A two-file request requires both
  registrations and inherits either refusal. Secondary flights hold all
  registered descriptors until terminal completion.
- `ActiveRegistry` filters duplicate, stale and foreign cookies when a driver
  receives completions through an independent queue. Readiness drivers such as
  epoll validate cookies against their own pending slots.
- `DrainGate` coalesces wakeups from a software producer. Arm before submission,
  publish before notifying, consume the primary wake before draining, and loop
  immediately on `DrainingDirty` before rearming.

## Verification

- `tests/kernel/linux/engine.rs` covers real epoll I/O, timers, cancellation and
  remote wakeups behind a live io_uring primary.
- `tests/kernel/unix/engine/secondary.rs` covers registered and bridged
  prototypes, scoped shutdown, failed probes, descriptor holds, capability
  loss, cancellation routing and queue pressure.
- Unit tests cover the registration namespace, active cookie registry and
  drain gate. The three `secondary::model` loom cases cover notification
  interleavings. The [Kani inventory](../verification.md) lists the registry
  and gate proofs and their negative controls.
