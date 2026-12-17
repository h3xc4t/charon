# Windows IoRing: planned work

The `WinIoRing` secondary runs positioned transfers on files registered
with `Engine::register_for_ioring` ([IoRing](../quirks.md#windows-ioring)).
Planned:

- [ ] Registered buffers through `BuildIoRingRegisterBuffers` (internal lowering of `Read`/`Write`)
  and `IORING_REF_REGISTERED` buffers, after single-shot ownership of
  registered buffers is pinned.
- [ ] A storage-only engine without IOCP that waits on the
  `SetIoRingCompletionEvent` handle directly.
- [ ] Measure whether `SubmitIoRing` returns before the transfer on real
  NVMe storage; the emulated disk tested showed no gain over IOCP.

Update architecture, coverage and quirks alongside each route, and record
native execution separately from cross-target checks.

[Windows IoRing API](https://learn.microsoft.com/windows/win32/api/ioringapi/)
