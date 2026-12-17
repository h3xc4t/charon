# Typed I²C and SMBus transactions

## Planned work

- [ ] Define I2C transactions as bounded ordered read and write messages with validated addresses. Probe 7-bit, 10-bit and SMBus capabilities separately. Keep repeated starts and final stop semantics explicit.
- [ ] Start with Linux i2c-dev I2C_FUNCS and I2C_RDWR. Preserve combined transfers in one submission. Reject unsupported flags and avoid forced claims of devices owned by kernel drivers. Probe equivalent routes independently on other targets.
- [ ] Keep synchronous adapter calls off the engine thread. Retain all messages and buffers through return. Report completed messages and valid read prefixes, including ambiguous write effects. Avoid automatic replay after cancellation or failure.
- [ ] Test a known register read on a controlled fixture, including repeated-start observation, NACK, arbitration loss, timeout, partial completion, adapter removal, exhaustion and teardown. Verify SMBus block lengths and packet error checking separately.

[Linux I²C userspace API](https://docs.kernel.org/i2c/dev-interface.html)

Update coverage and quirks with each route. Record native fixtures, refusal cases and both test profiles in [the native checklist](../native-kernel-verification.md).
