# Implement UART, USB, SPI and I²C peer transports

## Starting point

Serial and I²C controls have target-specific routes. #92 owns SPI transactions.

## Implementation and acceptance

- [ ] Frame UART and USB streams with resynchronization. Validate USB endpoint direction and transfer limits. Use paired transactions for cooperating SPI and I²C peripherals.
- [ ] Define polling, credits and segmentation for host-driven buses. Require explicit peer protocol selection. Keep arbitrary device commands outside the carrier API.
- [ ] Test partial transfers, line noise, stalls, resets and unplug using loopback or emulation first. Gate the SPI path on #92 and record fixture evidence.
- [ ] Exercise a two-way exchange through the [carrier API](../quic.md) where supported. Verify intact refusal, bounded storage and teardown. Record native results separately in [#42](https://github.com/h3xc4t/charon/pull/42).
