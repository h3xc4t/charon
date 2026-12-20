# Implement Redox network and IPC carriers

## Starting point

Redox readiness exists. Completion rings have a separate draft in #114.

## Implementation and acceptance

- [ ] Probe network, pipe and scheme descriptors separately. Use complete records only where the scheme guarantees them. Frame ordered streams.
- [ ] Drive cancellation and readiness via the event scheme independently of optional completion rings. Refuse paths lacking a reply channel.
- [ ] Test partial transfers, descriptor reuse, peer exit and cancellation in a Redox guest. Record QUIC provider availability separately.
- [ ] Exercise a two-way exchange through the [carrier API](../quic.md) where supported. Verify intact refusal, bounded storage and teardown. Record native results separately in [#42](https://github.com/h3xc4t/charon/pull/42).
