# Implement Unix socket and pipe carriers

## Starting point

Unix addresses, socket I/O and pipe operations. #120 exercises real sockets and framed pipes.

## Implementation and acceptance

- [ ] Drive AF_UNIX datagram, sequenced packet and stream sockets, including socket pairs, pathname and Linux abstract addresses. Limit Windows AF_UNIX to streams.
- [ ] Pair anonymous pipes and FIFOs. Support Windows named byte and message pipes, continuing partial message reads. Require exclusive writers or atomic frames.
- [ ] Test embedded NUL names, peer replacement, truncated records, unwanted descriptor cleanup, short writes, EOF mid-frame and concurrent cancellation.
- [ ] Exercise a two-way exchange through the [carrier API](../quic.md) where supported. Verify intact refusal, bounded storage and teardown. Record native results separately in [#42](https://github.com/h3xc4t/charon/pull/42).
