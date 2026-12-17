# Add Linux packet socket rings

## Implementation and acceptance

- [ ] Bind PACKET_MMAP and TPACKET_V3 to typed AF_PACKET sockets and a registered region. Separate kernel and user ownership of blocks and frames.
- [ ] Validate frame boundaries, publication ordering, recycling and default refusal of implicit copying. Coordinate wakeups with the primary.
- [ ] Prove bounds and generation transitions. Verify rollover, saturation, malformed metadata, interface loss and teardown on an isolated Linux fixture.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
