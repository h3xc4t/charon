# Implement bidirectional IPC message carriers

## Starting point

Descriptor transfer and shared buffer APIs alone do not supply a message queue.

## Implementation and acceptance

- [ ] Implement paired POSIX and System V queues and probe Mach messages, Windows ALPC or paired mailslots, and illumos or Solaris STREAMS messages.
- [ ] Require a stable reply endpoint, bounded record size and explicit handling of unexpected rights. Refuse one-way or unsupported channels.
- [ ] Test full queues, oversized messages, stale names, deleted peers and cleanup of attached resources with two processes.
- [ ] Exercise a two-way exchange through the [carrier API](../quic.md) where supported. Verify intact refusal, bounded storage and teardown. Record native results separately in [#42](https://github.com/h3xc4t/charon/pull/42).
