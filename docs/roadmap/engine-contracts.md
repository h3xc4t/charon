# Setup hooks, graph ports and sparse memory

Three engine contracts are modelled but not complete. Each slice ships
only once its platform behaviour can be verified natively.

## Implementation and acceptance

- [ ] **Setup hooks:** add the remaining connect fields, post-creation
  options and non-IP family options listed as planned in the
  [option catalogue](../options.md). Each option is validated before the
  socket is created or connected, and refused intact where the target
  lacks it. Benchmark the io_uring setup flags (`IORING_SETUP_SQPOLL`,
  `COOP_TASKRUN`, `DEFER_TASKRUN`, `SINGLE_ISSUER`) before exposing any as
  a `Config` field.
- [ ] **Descriptor-producing graph ports:** a graph hands one descriptor
  from `OpBuilder::open_seekable` to `OpBuilder::read_opened` today
  ([graphs](../architecture.md#graphs-and-streams)). Extend descriptor
  edges to other nodes that yield a descriptor, such as accepts and opens
  with write access, under the same rules: the graph owns the descriptor
  through the consumer's terminal event, a failed producer cancels its
  consumers, and a descriptor whose consumer ended first is closed when
  the producer completes. Pin cancellation at each edge, partial graphs
  and teardown.
- [ ] **Sparse memory:** connect a driver to `vm::sparse` once its native
  binding, flush and invalidate calls and their visibility guarantees can
  be verified. Hold each span through cancellation and teardown, including
  failed or partial native updates.
- [ ] Test success, refusal, exhaustion, cancellation and teardown for
  each slice on every applicable primary.

Update the affected architecture, coverage, options and quirks alongside
each slice. Record native execution separately from cross-target checks.

[Architecture](../architecture.md#open-work) · [Options](../options.md) · [Coverage](../coverage.md)
