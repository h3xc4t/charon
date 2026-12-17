# Complete filesystem and path operations

Windows already closes owned disk handles and flushes files on the blocking
pool. See the [architecture contract](../architecture.md#engine-and-routing)
and the [coverage matrix](../coverage.md#matrix).

## Windows path routes

1. Put handle-relative lookup on the blocking pool and keep the directory
   handle alive through completion. Prototype `NtCreateFile` with
   `OBJECT_ATTRIBUTES.RootDirectory` for `OpenAt` and `MkdirAt`. Check
   encoding, reparse-point handling, oplock waits and handle inheritance on
   NTFS. Test lookup after renaming the directory and validate unsupported
   path forms before mutation.
2. Use the same lookup for `Statx`. Test both final-link policies and leave
   fields unavailable when Windows cannot supply their portable meaning.
3. For `UnlinkAt` and `RenameAt`, verify the NT disposition and rename
   information classes against an open target, a nonempty directory and
   another volume. Preserve the target directory handle for rename and
   verify that a failed move leaves both names intact.
4. Classify `Fallocate` modes by native guarantees. Windows allocation-size
   updates can shorten EOF. Require a route that preserves file size and
   unrelated data whenever the requested mode promises that.

Place Windows kernel fixtures with the [existing engine tests](../../tests/kernel/windows/engine.rs).
Verify IOCP with the pool and a pool-only engine. Record native results in the
[native checklist](../native-kernel-verification.md).

## Implementation and acceptance

- [ ] Implement and verify the [Windows path routes](#windows-path-routes) on NTFS.
- [ ] Add typed truncate, hard and symbolic links, path and descriptor xattrs, file advice and range writeback. Route OPENAT2 through explicit OpenAt policies. Keep range writeback distinct from durable sync.
- [ ] Test path escapes, unsupported flags, metadata loss, partial allocation, descriptor limits and cross-filesystem failures on each native filesystem.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
