# Typed I²C and SMBus transactions

`I2cControl` covers adapter functions, address selection and SMBus quick, byte, byte-data and word-data transactions on Linux ([architecture](../architecture.md)). The rest needs an adapter with plain I²C messages and a controlled device; the local `i2c-stub` fixture has neither.

## Planned work

- [ ] Combined transfers through `I2C_RDWR`: bounded ordered read and write messages in one submission, with repeated starts and the final stop explicit. Validate addresses, including 10-bit addresses where `I2C_FUNC_10BIT_ADDR` reports them. Reject unsupported flags. Retain every message and buffer until return, and report completed messages and valid read prefixes.
- [ ] SMBus block and I²C-block transfers with engine-owned buffers, and packet error checking (`I2C_PEC`), each probed separately.
- [ ] Probe equivalent routes on other targets independently, such as FreeBSD `iic(4)` `I2CRDWR`.
- [ ] Test on a controlled fixture: observe a repeated start, NACK, arbitration loss, timeout, partial completion and adapter removal.

[Linux I²C userspace API](https://docs.kernel.org/i2c/dev-interface.html)

Update coverage and quirks with each route. Record native fixtures, refusal cases and both test profiles in [the native checklist](../native-kernel-verification.md).
