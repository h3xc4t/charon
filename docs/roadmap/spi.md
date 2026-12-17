# Typed SPI transactions

## Planned work

- [ ] Define a bounded transaction on a registered device with ordered transmit, receive and full-duplex segments. Specify clock mode, speed, bit order, word size, fill bytes, delays and chip-select boundaries.
- [ ] Validate segment lengths, aliasing and controller limits before admission. Preserve chip select across a compound request. Reject unsupported timing or framing before the first clock edge.
- [ ] Start with Linux spidev SPI_IOC_MESSAGE. Probe other targets independently. Keep blocking calls off the engine thread and retain descriptor, transfer array and buffers until return. Report uncertain partial effects without replaying writes.
- [ ] Test loopback and a peripheral with a known response. Verify framing on a logic analyzer, short results, contention, cancellation during a transfer, removal and teardown. Publish only verified receive bytes.

[Linux SPI userspace API](https://docs.kernel.org/spi/spidev.html)

Update coverage and quirks with each route. Record native fixtures, refusal cases and both test profiles in [the native checklist](../native-kernel-verification.md).
