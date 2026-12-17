# Concurrent Windows secondary backends

IoRing and RIO already run together beside IOCP; see
[engine and routing](../architecture.md#engine-and-routing) and
[coverage](../coverage.md). This page lists what is still planned.

## Planned

- [ ] **A completion key per secondary.** Both secondaries wake the port
  with the primary's wake key, so every collection drains both. A
  dedicated key would let `poll` and the task waiter's `receive_packet`
  drain only the secondary that rang. Measure the cost of the extra
  drain first: each is a user-mode queue check plus, for RIO, a
  `RIONotify` re-arm.

[Architecture](../architecture.md) · [Coverage](../coverage.md) · [Verification](../verification.md)
