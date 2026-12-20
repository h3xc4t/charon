# Implement Hyper-V sockets and VM carriers

## Starting point

Linux and Apple VsockAddress with stream operations.

## Implementation and acceptance

- [ ] Add Windows and FreeBSD Hyper-V service and VM GUID addresses, connect, listen, accept and address decoding. Keep CID and port separate.
- [ ] Frame streams and probe vsock datagram and sequenced packet independently. Invalidate identity on guest restart.
- [ ] Test address round trips, unsupported providers, mode restoration, disconnect and reconnection with recycled identifiers.
- [ ] Exercise a two-way exchange through the [carrier API](../quic.md) where supported. Verify intact refusal, bounded storage and teardown. Record native results separately in [#42](https://github.com/h3xc4t/charon/pull/42).
