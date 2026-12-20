# Implement TUN, TAP and virtual interface carriers

## Starting point

Ordinary UDP can use an OS-routed interface.

## Implementation and acceptance

- [ ] Add typed attachment and release for supported virtual IP and Ethernet queues, including Apple tunnel control setup from #118. Probe available drivers on each host.
- [ ] Separate device metadata from IP or Ethernet payloads. Validate direction, lengths and MTU. Keep control descriptors out of data paths.
- [ ] Test a paired tunnel, packet information headers, MTU change, queue closure and privilege refusal without changing the host default route.
- [ ] Exercise a two-way exchange through the [carrier API](../quic.md) where supported. Verify intact refusal, bounded storage and teardown. Record native results separately in [#42](https://github.com/h3xc4t/charon/pull/42).
