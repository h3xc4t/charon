# Setup hooks

Remaining engine contracts need native verification.

## Implementation and acceptance

- [ ] **Setup hooks:** add the non-IP family options listed as planned in the
  [option catalogue](../options.md). Each option is validated before the
  socket is created or connected, and refused intact where the target
  lacks it.
- [ ] Test success, refusal, exhaustion, cancellation and teardown for
  each slice on every applicable primary.

Update the affected architecture, coverage, options and quirks alongside
each slice. Record native execution separately from cross-target checks.

[Architecture](../architecture.md#open-work) · [Options](../options.md) · [Coverage](../coverage.md)
