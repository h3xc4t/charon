# Setup hooks and graph ports

Remaining engine contracts need native verification.

## Implementation and acceptance

- [ ] **Setup hooks:** add the non-IP family options listed as planned in the
  [option catalogue](../options.md). Each option is validated before the
  socket is created or connected, and refused intact where the target
  lacks it.
- [ ] **Descriptor-producing graph ports:** extend the
  [shipped graph descriptor edges](../architecture.md#graphs-and-streams)
  to socket and pipe creation. The graph owns the descriptor
  through the consumer's terminal event, a failed producer cancels its
  consumers, and a descriptor whose consumer ended first is closed when
  the producer completes. Pin cancellation at each edge, partial graphs
  and teardown.
- [ ] Test success, refusal, exhaustion, cancellation and teardown for
  each slice on every applicable primary.

Update the affected architecture, coverage, options and quirks alongside
each slice. Record native execution separately from cross-target checks.

[Architecture](../architecture.md#open-work) · [Options](../options.md) · [Coverage](../coverage.md)
