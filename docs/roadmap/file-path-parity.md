# Complete filesystem and path operations

## Implementation and acceptance

- [ ] Add Windows `OpenAt`, `Statx`, `UnlinkAt`, `RenameAt`, `MkdirAt` and allocation routes where the kernel preserves the requested semantics. Preserve directory-relative lookup, encoding and failure effects.
- [ ] Add typed truncate, hard and symbolic links, path and descriptor xattrs, file advice and range writeback. Route OPENAT2 through explicit OpenAt policies. Keep range writeback distinct from durable sync.
- [ ] Test path escapes, unsupported flags, metadata loss, partial allocation, descriptor limits and cross-filesystem failures on each native filesystem.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
