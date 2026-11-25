# Windows IoRing storage backend

Start with a probed storage-only read/write slice on registered files with explicit offsets.

## Implementation and acceptance

- [ ] Probe supported ring versions, opcodes, entry limits and completion notification settings. Choose a standalone wait route or the completion integration plan for coexistence with IOCP.
- [ ] Reserve both slot and ring capacity before submission. Define queue rollback, cancellation support, completion errors and per-driver file and slab registration identity.
- [ ] Verify on native Windows with ring support and with absence/refusal. Cover short transfers, queue saturation, failed registration, output lifetime, cancellation and teardown. Stage registered buffers after single-shot ownership is pinned.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Coverage](../coverage.md)

[Windows IoRing API](https://learn.microsoft.com/windows/win32/api/ioringapi/)
