# Implement raw Ethernet and packet device carriers

## Starting point

Linux raw and cooked packet addresses and netmap buffer ownership. #118 adds NDRV creation.

## Implementation and acceptance

- [ ] Implement AF_PACKET, bidirectional BPF, NDRV and netmap paths. Probe DLPI on illumos and Solaris and available Windows packet drivers. Reject capture-only devices.
- [ ] Validate link type, interface, VLAN, peer, private protocol discriminator and payload length. Strip padding and outgoing echoes. Share the record contract with #82 and #36.
- [ ] Use paired virtual links for malformed lengths, VLAN mismatch, echo suppression, privilege denial, ring exhaustion and teardown.
- [ ] Exercise a two-way exchange through the [carrier API](../quic.md) where supported. Verify intact refusal, bounded storage and teardown. Record native results separately in [#42](https://github.com/h3xc4t/charon/pull/42).
