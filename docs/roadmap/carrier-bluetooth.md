# Implement Bluetooth L2CAP and RFCOMM carriers

## Starting point

Typed Bluetooth addresses and protocol checks on Linux and supported BSDs. Windows exposes RFCOMM.

## Implementation and acceptance

- [ ] Map L2CAP records to negotiated inbound and outbound limits. Segment below the required payload size. Frame RFCOMM streams.
- [ ] Pin adapter, remote device and channel or PSM. Handle reconnect and permission changes. Refuse unsupported Windows L2CAP.
- [ ] Test asymmetric MTUs, short reads, adapter removal, peer loss and cancellation on a paired link.
- [ ] Exercise a two-way exchange through the [carrier API](../quic.md) where supported. Verify intact refusal, bounded storage and teardown. Record native results separately in [#42](https://github.com/h3xc4t/charon/pull/42).
