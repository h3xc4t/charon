# Implement IP socket carriers and SCTP records

## Starting point

TCP and UDP operations with optional UDP QUIC.

## Implementation and acceptance

- [ ] Keep UDP interoperable over IPv4 and IPv6. Add framed TCP tunnels and typed SCTP association and stream selection on probed hosts.
- [ ] Validate SCTP record boundaries and notifications. For raw IP require a dedicated protocol, validated lengths and pinned endpoints. Refuse ambiguous fragments.
- [ ] Test independent UDP peers, IPv6 scope, SCTP partial delivery and association loss, raw privilege denial and malformed headers.
- [ ] Exercise a two-way exchange through the [carrier API](../quic.md) where supported. Verify intact refusal, bounded storage and teardown. Record native results separately in [#42](https://github.com/h3xc4t/charon/pull/42).
