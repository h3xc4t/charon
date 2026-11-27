# Windows IoRing storage backend

Start with a probed storage-only read/write slice on registered files with explicit offsets.

## Completion integration and quirks

- **No native IOCP binding:** `SetIoRingCompletionEvent` binds a Win32 Event handle rather than posting directly to an I/O completion port.
- **Coexistence with IOCP:** Bridge the completion event using documented Win32 `CreateThreadpoolWait` / `SetThreadpoolWait` posting a coalesced sentinel packet via `PostQueuedCompletionStatus` (avoiding undocumented `NtAssociateWaitCompletionPacket` per `AGENTS.md` §9). Pin the reset/drain/rearm order from [backend completion integration](backend-completion-integration.md): clear armed flag -> `ResetEvent` -> drain `PopIoRingCompletion` -> rearm `SetThreadpoolWait` -> re-drain `PopIoRingCompletion` once to close the rearm gap.
- **Teardown:** Disarm with `SetThreadpoolWait(wait, NULL, NULL)`, wait via `WaitForThreadpoolWaitCallbacks(wait, TRUE)`, and close the wait before closing the `HIORING`.
- **Standalone primary option:** Storage-only engines without IOCP can wait directly on the `SetIoRingCompletionEvent` handle.

## Implementation and acceptance

- [ ] Probe supported ring versions, opcodes, entry limits and completion notification settings. Choose a standalone wait route or the IOCP bridge above for coexistence.
- [ ] Reserve both slot and ring capacity before submission. Define queue rollback, cancellation support, completion errors and per-driver file and slab registration identity.
- [ ] Verify on native Windows with ring support and with absence/refusal. Cover short transfers, queue saturation, failed registration, output lifetime, cancellation and teardown. Stage registered buffers after single-shot ownership is pinned.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Coverage](../coverage.md) · [Backend integration](backend-completion-integration.md)

[Windows IoRing API](https://learn.microsoft.com/windows/win32/api/ioringapi/)
