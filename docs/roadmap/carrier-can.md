# Implement CAN XL, ISO-TP, J1939 and raw CAN carriers

## Starting point

Linux raw, ISO-TP and J1939 addressing, classical and FD codecs. NetBSD has a limited raw boundary.

## Implementation and acceptance

- [ ] Add a checked Linux XL codec and opt-in capability probe. Validate SDT, acceptance field, flags and length. Use complete unicast ISO-TP and J1939 PDUs where possible.
- [ ] Segment classical and FD traffic explicitly. Bind both directions to interface and peer configuration. Filter echoes and error frames. Probe NetBSD separately.
- [ ] Test 8-byte classical, 64-byte FD and XL boundaries, bus-off, ID reuse, PDU timeout and peer loss on virtual and native buses.
- [ ] Exercise a two-way exchange through the [carrier API](../quic.md) where supported. Verify intact refusal, bounded storage and teardown. Record native results separately in [#42](https://github.com/h3xc4t/charon/pull/42).
