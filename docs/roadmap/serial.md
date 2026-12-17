# Serial port configuration, transfers and events

## Planned work

- [ ] Define a typed port for UART and USB serial devices. Validate baud rate, data bits, parity, stop bits and flow control before mutation. Specify exclusive access, aliases and restoration on failed setup or close.
- [ ] Reuse stream Read and Write for partial byte transfers. Define event masks for line changes, break and errors. Keep readiness arming internal. Separate read timeout, EOF, output drain and physical disconnect.
- [ ] Probe Unix termios and nonblocking readiness, then Windows COM configuration, overlapped I/O and WaitCommEvent. Hold event masks, buffers and handles through terminal completion. Refuse unavailable settings intact.
- [ ] Test paired PTYs and virtual COM ports in both profiles. Verify cancellation during waits, backpressure, stale IDs, hot unplug and teardown. Use a physical loopback fixture for modem lines and hardware flow control.

[Windows communication events](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-waitcommevent)

Update coverage and quirks with each route. Record native fixtures, refusal cases and both test profiles in [the native checklist](../native-kernel-verification.md).
