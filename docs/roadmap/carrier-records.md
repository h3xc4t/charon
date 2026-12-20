# Implement bounded carrier I/O and fragment reassembly

## Starting point

Generic engine I/O and UDP QUIC. #120 adds caller-driven fixed peers and ordered framing.

## Implementation and acceptance

- [ ] Bind each peer and incarnation to bounded receive, transmit and timer slots. Preserve output across Busy and cancel outstanding operations before recycling slots.
- [ ] Define explicit, versioned segmentation for small links. Bound concurrent messages, bytes and expiry per peer. Reject overlap, stale IDs, inconsistent totals and incomplete records.
- [ ] Exercise paired peers, loss, reordering, duplicates, timeout, slot reuse and backpressure with 8, 64 and 1200-byte fixtures. Deliver each complete datagram once.
- [ ] Exercise a two-way exchange through the [carrier API](../quic.md) where supported. Verify intact refusal, bounded storage and teardown. Record native results separately in [#42](https://github.com/h3xc4t/charon/pull/42).
