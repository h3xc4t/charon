# Concurrent Windows secondary backends

Run Windows `IoRing` (files) and registered I/O (sockets) beside IOCP in one
engine. Build on the single-secondary protocol in
[backend completion integration](backend-completion-integration.md); each
backend's own binding stays in its roadmap.

## Gaps in the single-secondary baseline

- **One secondary slot:** `Engine` holds one `Secondary`, and
  `Lane::of(backend, secondary: Option<Backend>)` compares against one
  backend. `IoRing` and RIO serve disjoint kinds and descriptors, so both
  should be active at once.
- **IOCP key routing:** `src/sys/iocp.rs` knows `IO_KEY`, `WAKE_KEY`,
  `SIGNAL_KEY` and `RESOLVE_KEY`. Neither `poll` nor `receive_packet` (the
  task waiter's packet path) routes a secondary's completion key.
- **Routing policy:** `WinIoRing` and `WinRio` rank ahead of `WinIocp`, so an
  active secondary takes every kind it supports on every descriptor it
  registered. IOCP can already run those operations; the secondaries win
  only on cost.

## Implementation and acceptance

- [ ] Hold a bounded set of secondaries (at most one per backend, sized at
  startup) and route by `Lane::Secondary(index)` chosen against the mask of
  active secondaries. Give each its own `DrainGate` and `ActiveRegistry`,
  and drain every one in `Engine::collect` after `primary.poll`.
  `RegistrationNamespace` already records one bit per backend.
- [ ] Give each secondary a dedicated IOCP completion key. `poll` and
  `receive_packet` treat it as that secondary's wakeup, so `collect` drains
  only the secondaries that rang.
- [ ] Decide whether `IoRing` and RIO take a kind by default or need a
  per-descriptor or per-kind opt-in, and record the choice in coverage.
- [ ] Test on native Windows: IOCP, `IoRing` and RIO active together; a
  graph whose nodes land on all three; cancellation and teardown across
  them; and the task waiter's staged packets beside both secondary keys.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Coverage](../coverage.md) · [Verification](../verification.md)
