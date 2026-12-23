# Typed SPI transactions

`charon::spi` runs bounded transactions on Linux `spidev` devices, as blocking calls
outside the engine. Its loopback and peripheral checks have not run, so the API may
still change.

## Open work

- [ ] Run the three ignored `spi` tests in a controller's own loopback
  (`tests/kernel/linux/spi.rs`). On a Raspberry Pi 5, `sudo dtparam spi=on` creates
  `/dev/spidev0.0` until the next boot and takes GPIO7 to GPIO11. Nothing may be
  connected to them. Older models refuse loopback and need a wire from MOSI to MISO.
  `/dev/spidev10.0` holds the boot firmware: never write to it.
- [ ] Test a peripheral with a known response. Verify clock mode, chip select and framing
  on a logic analyzer, then contention and removal.
- [ ] Add an engine operation that runs on the pool and keeps the descriptor and buffers
  until it returns, as `I2cControl` does.
- [ ] Probe other targets independently.

[Linux SPI userspace API](https://docs.kernel.org/spi/spidev.html)

Record native fixtures, refusal cases and both test profiles in
[the native checklist](../native-kernel-verification.md).
