# Complete filesystem and path operations

## Implementation and acceptance

- [ ] Finish Windows OpenAt, Close, Statx, UnlinkAt, RenameAt, MkdirAt, allocation and sync routing. Preserve directory-relative lookup, encoding and failure effects. Keep blocking flush off the engine thread.
- [ ] Add typed truncate, hard and symbolic links, path and descriptor xattrs, file advice and range writeback. Route OPENAT2 through explicit OpenAt policies. Keep range writeback distinct from durable sync.
- [ ] Test path escapes, unsupported flags, metadata loss, partial allocation, descriptor limits and cross-filesystem failures on each native filesystem.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
