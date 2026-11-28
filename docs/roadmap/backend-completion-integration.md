# Backend completion and registration integration

Defines how optional secondary completion backends coexist alongside an engine's
primary driver (`io_uring`, `epoll`, `kqueue`, or `IOCP`) while preserving
slot ownership, routing priority, queue-full refusal, and teardown quiescence.

## Architecture and contracts

### 1. Backend identity, registration namespaces, capability loss, and resource holds

- **Per-slot owning backend (`Flight::backend`):** Every admitted operation records its exact owning `Backend` on its slot. `Engine::request_cancel` dispatches cancellation strictly to the owning driver (`Lane::of(backend, secondary)`), so cross-driver cancellations never reach another backend.
- **Priority and queue-full preservation (`AGENTS.md` §7):** `Lanes::offer_all` evaluates `candidates(kind, self.active)` in `Backend` priority order. `Start::Declined` advances to the next candidate; `Start::Rejected(ErrorKind::Busy)` stops immediately and returns `Busy` intact without spilling to lower-priority backends.
- **Registration namespaces and capability loss (`RegistrationNamespace`):** `RegisteredFile::secondary` tracks per-backend registration success (`registered: BackendMask`) and optional-registration failure (`declined: BackendMask`) alongside the primary's `Attachment`. If an optional secondary declines registration on a descriptor, primary registration still succeeds and the declined secondary returns `Start::Declined` for operations targeting that descriptor so they fall through to the next candidate. `register`, `adopt` and `adopt_pair` record the namespace; `unregister`, `detach` and `detach_pair` release it. A two-file request (`Splice`, `Tee`, `CopyFileRange`) counts a backend as registered only on both files and as declined on either.
- **Resource holds:** Any operation accepted by a secondary backend, submitted directly or as a graph node, retains `Arc<OwnedDescriptor>` for every registered file it names (both files of a two-file request) in `Flight::hold` until terminal completion, so `Engine::unregister` and `Engine::detach` refuse with `ErrorKind::Busy` until the secondary completes.
- **Duplicate, stale, and foreign completion filtering (`ActiveRegistry<CAP>`):** Each secondary tracks its own bounded in-flight `(slot, generation, kind)` cookies inline and drops duplicate completions, stale generations after slot reuse, and cookies owned by another backend before events enter `Engine::incoming`.

### 2. Bounded notification protocol (`DrainGate`)

`src/sys/secondary.rs::DrainGate` implements a five-state lock-free atomic protocol (`Idle`, `Armed`, `Notified`, `Draining`, `DrainingDirty`) enforcing `AGENTS.md` §11:

1. **Admission:** The engine calls `arm()` after admitting an operation and before submitting it. `arm` moves only `Idle -> Armed`, so a pending `Notified` or a drain in progress is kept. A producer therefore never notifies into `Idle` for live work, and `notify_ready()` ignores `Idle`: such a notify trails the drain of its own completion.
2. **Producer:** Publishes completions (`Release`), then calls `DrainGate::notify_ready()`. Returns `true` iff transitioning `Armed -> Notified`, ringing the OS notifier at most once per armed cycle; all other transitions coalesce (setting `DrainingDirty` if the consumer is currently draining).
3. **Consumer (`Engine::collect`):** Primary consumes/resets its OS notifier first (`primary.poll`), then the secondary calls `begin_drain()` (a swap, so it orders against a producer's compare-exchange; loom finds a lost reset with a plain store), drains completions to empty, and calls `finish_drain(in_flight > 0)`. If `finish_drain` observes `DrainingDirty`, it resets to `Draining` and returns `true` so the consumer loops immediately without sleeping (zero lost wakeups).

### 3. Platform coexistence mapping

| Platform / Backend | Notification binding to primary | Reset / drain / rearm order |
|---|---|---|
| Linux `LinuxLibaio` + `io_uring` / `epoll` | `IOCB_FLAG_RESFD` targeting primary's `Notifier::EventFd` (zero extra threads or signals) | Primary consumes `eventfd` -> `begin_drain` -> `io_getevents(min_nr = 0)` until 0 -> `finish_drain` |
| FreeBSD `BsdKernelAio` + `kqueue` | Native `SIGEV_KEVENT` (`EVFILT_AIO` directly in primary `kqueue` fd, cookie in `sigev_value`) | Delivered directly by `kevent()`; no separate wakeup reset needed (`aio_return` once; wait on `AIO_NOTCANCELED`) |
| Windows `WinRio` + `IOCP` | Native `RIO_NOTIFICATION_COMPLETION` (`RIO_IOCP_COMPLETION`) with dedicated sentinel key | IOCP delivers sentinel key -> clear `notify_armed` -> drain `RIODequeueCompletion` to 0 -> if `in_flight > 0`, rearm `RIONotify` (posts immediately on gap completions) |
| Windows `WinIoRing` + `IOCP` | `SetIoRingCompletionEvent` bridged via documented `CreateThreadpoolWait` / `SetThreadpoolWait` -> coalesced `PostQueuedCompletionStatus` (avoids undocumented `NtAssociateWaitCompletionPacket` per §9) | Clear armed flag -> `ResetEvent` -> drain `PopIoRingCompletion` -> rearm `SetThreadpoolWait` -> re-drain `PopIoRingCompletion` once to close rearm race; teardown cancels wait + `WaitForThreadpoolWaitCallbacks(wait, TRUE)` |

The remaining completion mechanisms bind to a primary in the same way.
Their opt-in tiers and quirks are planned with the remaining operation
coverage; these rows record only how each would reach the primary.

| Platform / Backend (planned) | Notification binding to primary | Reset / drain / rearm order |
|---|---|---|
| macOS `DarwinDispatchIo` + `kqueue` | `dispatch_io` handler posts through the primary's `EVFILT_USER` `Notifier`, as the prototype does | Primary consumes `EVFILT_USER` -> `begin_drain` -> drain the handler queue -> `finish_drain`; teardown waits for every handler before buffers are released |
| `PosixAio` / `DarwinPosixAio` + primary | `SIGEV_THREAD` handler posts through the `Notifier`, avoiding signals; `SIGEV_SIGNAL` through Linux `signalfd` is the alternative, while macOS `EVFILT_SIGNAL` loses the cookie and must scan with `aio_error` | As `LinuxLibaio`: primary consumes its wakeup -> `begin_drain` -> `aio_error`/`aio_return` per admitted cookie -> `finish_drain` |
| Windows `WinApc` + `IOCP` | Completion routines run on the engine thread during an alertable `GetQueuedCompletionStatusEx`, so they record results without a cross-thread wakeup | Alertable wait returns `WAIT_IO_COMPLETION` -> drain recorded results; no `DrainGate` producer runs on another thread |
| Windows `WinEventWait` + `IOCP` | Each event handle bridged with `CreateThreadpoolWait` / `SetThreadpoolWait` to a coalesced `PostQueuedCompletionStatus`, as `WinIoRing` | As `WinIoRing`, which also removes the 64-handle `WaitForMultipleObjects` limit |

Integration paths not yet routed through the secondary (planned):

- **Streams:** `AcceptMultishot`, `RecvMultishot` and their fallbacks start on the primary directly, not through `offer_all`, so a secondary such as `WinRio` (listed for `Recv` and `RecvMultishot`) cannot serve a stream.
- **Registered buffers:** `RegistrationNamespace` covers registered files only; `RegisteredSlab` attachment waits for the first secondary that registers buffers (`WinIoRing`, `WinRio`).
- **Windows coexistence tests:** no kernel test yet runs a secondary beside IOCP and the task waiter's staged packets.
## Verification

- **Unit tests (`tests/unit/portable/sys/secondary.rs`):** `ActiveRegistry` capacity/duplicate/stale checks, `DrainGate` coalescing and dirty-rearm race, `RegistrationNamespace` capability loss.
- **Loom concurrency model (`tests/loom/portable/sys/secondary.rs`):** `producer_and_consumer_never_lose_a_wakeup`, `concurrent_producers_coalesce_without_losing_completions` and `arming_a_second_operation_keeps_the_first_wakeup` under `--cfg=loom` (exhaustive interleavings). The consumer sleeps on a `loom::sync::Notify` whenever work is outstanding, so a lost wakeup deadlocks the model; each model also checks at most one ring per arm cycle. Run with `cargo --config "target.'cfg(all())'.rustflags=['--cfg=loom']" test --release --lib secondary::model`.
- **Kani proofs (`tests/kani/portable/sys/secondary.rs`):** `secondary_registry_rejects_duplicates_and_stale_generations` and `drain_gate_transitions_preserve_wakeup_invariant` (with negative controls; see [verification](../verification.md)).
- **Live engine coexistence tests (`tests/kernel/unix/engine/secondary.rs`):** `Secondary::Prototype` running alongside Linux `io_uring`, `epoll`, kqueue and `BlockingPool` (labelled with a backend that ranks ahead of every Unix primary in the routing row under test) covering failed probe, cross-thread `Notifier` wakeup, duplicate/stale/foreign cookie filtering, `Busy` queue pressure without spilling, capability-loss fallback, `unregister` `Busy` hold for direct, graph-node and two-file operations, capability loss kept across detach and adopt, cross-driver cancellation, and scope teardown.

[Architecture](../architecture.md) · [Coverage](../coverage.md) · [Verification](../verification.md)
