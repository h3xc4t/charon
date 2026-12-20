# System socket fixtures

Complete the privileged and physical checks from [#118](https://github.com/h3xc4t/charon/pull/118).
Use the [socket contracts](../sockets.md#remaining-system-socket-families).
Record the kernel, revision, primary, capability and result in
[native verification](../native-kernel-verification.md) and #42.

- [ ] On an isolated Mac, extend `kernel_event_filter_and_header` with
  controlled event delivery. Require the selected event and exclude a
  nonmatching event. Cancel a pending receive and repeat on pool and kqueue.
- [ ] Require successful control attachment in an opt-in fixture separate
  from `system_attachment_validation_and_release`. Read back the assigned
  unit, drop the last descriptor and verify release. A permission refusal
  only verifies the unprivileged path.
- [ ] On a spare Ethernet interface, verify NDRV receives a matching unicast
  frame and excludes a different EtherType. Test failed filter installation,
  pending cancellation and successful reattachment after last close.
- [ ] With paired Linux radios, repeat `simulated_radio_datagram` using real
  PAN addresses in both directions. Check peer loss and descriptor counts.
  Coordinate physical CAN names with #132 and radio framing with #133.
  Virtual CAN and simulated radios provide separate evidence.

Use bounded waits. Restore interface state after each run. Keep identifiers
and unrelated traffic out of logs. Retire this plan once the fixtures and
results are in the native catalogue.
