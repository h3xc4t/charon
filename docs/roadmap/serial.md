# Serial devices: remaining work

`SerialControl` (`Configure`, `Discard`, `Access`) runs on `Inline` on
Unix, and terminal bytes move through `Read` and `Write` on the readiness
and completion primaries; see [serial devices](../quirks.md#serial-devices).
The rest is planned:

- [ ] Windows communication ports: `SetCommState`, `PurgeComm` and
  exclusive opens on `Inline`, transfers through overlapped `ReadFile` and
  `WriteFile` with `SetCommTimeouts`, and `WaitCommEvent` on the completion
  port. Needs a guest with a communication port; the local Windows 11
  arm64 guest has none.
- [ ] Line events: modem-line changes, break and parity or framing errors.
  On Unix they need `TIOCMIWAIT` (a wait on the line) or in-band marking
  (`PARMRK`), which no pseudoterminal produces; verify on a physical
  loopback fixture with hardware flow control.
- [ ] Output drain (`tcdrain`, `TCSADRAIN`) under the planned opt-in for
  operations that wait on another party.
- [ ] Hot unplug of a USB serial adapter: the error a pending transfer and
  later controls see.

Record native fixtures, refusal cases and both test profiles in
[the native checklist](../native-kernel-verification.md).
