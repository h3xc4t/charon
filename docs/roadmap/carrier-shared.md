# Implement shared-memory packet queues

## Starting point

Shared mappings and handle transfer exist independently of a queue protocol.

## Implementation and acceptance

- [ ] Build paired bounded queues over supported POSIX, System V, memfd, Windows section, Apple and guest shared mappings.
- [ ] Specify publication and wakeup ordering, validated lengths, credits and peer generations. Reclaim slots only after both sides release ownership.
- [ ] Model publication and wake races with loom. Test wraparound, invalid lengths, stalled readers and peer death across processes.
- [ ] Exercise a two-way exchange through the [carrier API](../quic.md) where supported. Verify intact refusal, bounded storage and teardown. Record native results separately in [#42](https://github.com/h3xc4t/charon/pull/42).
