# Implement IEEE 802.15.4 radio transport

## Starting point

Socket creation and shape checks are in #118.

## Implementation and acceptance

- [ ] Use #118 PAN and short or extended addressing. Verify channel, source, reply path and effective payload before sending.
- [ ] Prefer UDP over an existing IP adaptation. For direct MAC traffic bound reassembly and isolate peer generations.
- [ ] Test simulated radios, conflicting PANs, duplicate fragments, frame loss, expiry and device removal.
- [ ] Exercise a two-way exchange through the [carrier API](../quic.md) where supported. Verify intact refusal, bounded storage and teardown. Record native results separately in [#42](https://github.com/h3xc4t/charon/pull/42).
