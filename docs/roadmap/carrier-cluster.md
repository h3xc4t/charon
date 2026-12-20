# Implement TIPC and Netlink userspace transports

## Starting point

Linux Netlink addressing and headers. #118 adds TIPC socket shapes.

## Implementation and acceptance

- [ ] Pin TIPC service resolution to a peer. Drive DGRAM, RDM, SEQPACKET and framed STREAM. Separate topology events.
- [ ] Restrict Netlink to NETLINK_USERSOCK unicast. Check sender, namespace, port lifetime, alignment and lengths. Exclude kernel and multicast traffic.
- [ ] Test service rebinding, port reuse, malformed batches, truncation and peer disappearance in isolated namespaces.
- [ ] Exercise a two-way exchange through the [carrier API](../quic.md) where supported. Verify intact refusal, bounded storage and teardown. Record native results separately in [#42](https://github.com/h3xc4t/charon/pull/42).
