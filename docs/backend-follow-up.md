# Backend follow-up plan

This plan covers the remaining core and macOS/BSD work. The
[coverage matrix](coverage.md) records which routes callers can use today.

## Current baseline

- Table-backed `RawFcntl`, hazmat fcntl and ioctl, and the 16-byte io_uring
  command path are implemented. The raw-control suite ran on Linux.
  macOS and FreeBSD were cross-checked for that change. The existing
  [raw-control tests](../src/engine/unix_tests/raw_fcntl.rs) cover admission,
  refusal and engine-owned descriptor state. See the
  [raw-control contract](options.md#raw-controls) and
  [verification record](https://github.com/h3xc4t/charon/pull/14).
- The handoff allocation experiment is complete. Uninitialized boxed storage
  saved 3.5% of startup at the default configuration, below the 10% gate.
  The pool uses initialized storage and has a regression test for stale
  bytes after a short producer. The [allocation study](buffer-allocation.md)
  records the results and the current contract.
- macOS and FreeBSD have native kqueue and pool coverage. The FreeBSD
  reservation tests cover UFS and ZFS. The reservation route remains opt-in
  because UFS can allocate blocks before returning `EFBIG`. See
  [the file-size contract](quirks.md#file-size) and the
  [native reservation results](https://github.com/h3xc4t/charon/pull/13).
- `CopyFileRange` has blocking-pool routes on Linux and FreeBSD. The
  [syscall wrapper](../src/sys/unix.rs) and
  [pool dispatch](../src/pool.rs) gate it to those two.
- `WatchVnode` runs natively on FreeBSD's kqueue and is planned on macOS
  (see [vnode watches](quirks.md#vnode-watches)).
- Hosted CI did not start jobs on the
  [latest audited main run](https://github.com/h3xc4t/charon/actions/runs/45623862082)
  because of an account billing or spending-limit block. The workflow
  includes macOS runtime jobs and FreeBSD cross-checks.
  [Workflow](../.github/workflows/ci.yml)

## Remaining work

### 1. Make native verification repeatable

- [ ] Resolve the Actions billing or spending-limit block with the account
  owner. Get a current main workflow run to execute its Linux and macOS
  jobs and the FreeBSD cross-checks.
- [x] Document a repeatable FreeBSD VM run with UFS and ZFS fixtures.
  Record the tested commit, OS and architecture, filesystem, active backend
  mask and test profile. Run kqueue with the pool and pool-only, including
  the standalone limit and signal binaries. Compare fixture behavior
  against the reservation tests.
  Done: [native runs](native-runs.md) records the procedure and the
  FreeBSD 15.1 run on UFS and ZFS.
- [ ] Run the existing raw-control suite on native macOS and FreeBSD in
  debug and release. Check safe queries, intact refusal of guarded changes,
  and pool admission under the blocking opt-in where applicable. Include
  the engine-local and shared-pool paths where the suite exercises them.
  Run the applicable hazmat cases with `cfg(charon_hazmat)`.
  FreeBSD done (see [native runs](native-runs.md)); it found and fixed a
  stale expected list in `supported_kinds_follow_the_kqueue_configuration`.
  macOS remains: it needs Apple hardware.
- [ ] Reconcile the macOS pool `RawFcntl` support assertion in
  `supported_kinds_follow_the_kqueue_configuration` with the guarded
  admission contract. PR #19 reproduced the mismatch on its unchanged
  baseline. Pin default and opt-in cases against both the support query
  and actual submission.
  The FreeBSD fix adds `RawFcntl` to the expected list on every kqueue
  target, which matches the support query; macOS still needs a native run
  and the default and opt-in submission pins.

### 2. Probe FreeBSD file-range copy

- [x] Probe `copy_file_range` on UFS and ZFS. Cover explicit offsets and
  current file positions, EOF and short copies, sparse ranges, copies
  between filesystems and `RLIMIT_FSIZE`. Record return counts, raw
  errors, cursor changes, destination extent and content. Use an isolated
  process for `SIGXFSZ` cases.
  Done on FreeBSD 15.1: results match Linux, except that ZFS refuses a
  copy crossing `RLIMIT_FSIZE` whole and copies across file systems
  succeed (see [quirks](quirks.md)).
- [x] If the results fit Charon's completion contract, wire the FreeBSD
  blocking-pool route. Keep both regular-file descriptors alive until
  terminal completion. Report short counts and classify failures by
  observed effect. If a kernel failure can change the destination and
  the effect cannot be made safe by default, document the required tier
  or keep the route unsupported.
- [x] Update coverage and add native regression tests for successful,
  unsupported and limit cases. Give any graph lowering the same completed
  byte-count and failure guarantees as the existing Linux route.
  Done: `unix_tests/copy_file_range.rs` and `tests/limits.rs`. A
  file-to-file `Transfer` lowers to the same copy wherever the engine
  supports `CopyFileRange`, so FreeBSD no longer bounces it through
  handoff buffers.

[FreeBSD copy_file_range(2)](https://man.freebsd.org/cgi/man.cgi?query=copy_file_range&sektion=2)

### 3. Add one-shot kqueue vnode watches

- [x] Define the typed `WatchVnode` request and completion, including
  event flags, coalescing and what happens when watched access is revoked.
  Use `EVFILT_VNODE` for the initial native macOS and FreeBSD routes.
  Done: `SyscallOp::WatchVnode`, `VnodeEvents` and `Done::WatchVnode`;
  FreeBSD route in [the kqueue driver](../src/sys/kqueue.rs).
- [ ] Reserve each active `(kevent.ident, EVFILT_VNODE)` key before registration.
  Reject a second request for the same key with `Busy` and return it intact.
  Keep the key reserved through terminal watch cleanup. Test that a duplicate
  cannot replace the first watch and that canceling an accepted watch on a
  different key leaves the other accepted watch deliverable. Verify that a
  new request for the original key succeeds after cleanup.
  Not done as written: each watch registers its own duplicate of the target
  (`Target::duplicate`), so two watches never share a key and the `Busy`
  path cannot arise. `watches_on_one_descriptor_are_independent` pins that
  both deliver, that canceling one leaves the other and that a later watch
  works. Decide whether that replaces this item.
- [ ] Retain the watched descriptor through completion. Test that event
  delivery, cancellation and teardown release the watch exactly once and
  that stale events cannot complete a reused slot. Exercise rename, delete
  and at least one content or attribute change on both systems.
  FreeBSD done (`unix_tests/vnode.rs`, UFS and ZFS); macOS remains.
- [ ] Record platform differences and update the coverage matrix after
  native verification.
  FreeBSD done ([vnode watches](quirks.md#vnode-watches), coverage `N`);
  macOS remains.

[Apple vnode notifications](https://developer.apple.com/library/archive/documentation/Darwin/Conceptual/FSEvents_ProgGuide/KernelQueues/KernelQueues.html) ·
[FreeBSD kqueue(2)](https://man.freebsd.org/cgi/man.cgi?query=kqueue&sektion=2)

### 4. Close the signal and DragonFly verification gaps

- [x] Extend native FreeBSD signal tests beyond the process-directed
  baseline. Isolate thread-directed delivery, real-time signal numbers,
  queued values and ordering, and cancellation with a pending signal.
  Update the [signal contract](quirks.md#signal-waits-and-other-threads-signal-masks)
  with the observed guarantees and any required refusal.
  Done: `unix_tests/signals.rs` passes on FreeBSD 15.1; no refusal was
  needed.
- [ ] Establish a native DragonFly baseline. Build and exercise kqueue
  and pool-only in a VM, covering readiness, cancellation, teardown,
  signal delivery and basic file I/O. Record platform-specific failures
  and qualify coverage claims to match the results.
  Blocked: DragonFly's packaged Rust is 1.85.1, below the 1.100 MSRV, and
  rustup ships no DragonFly host toolchain.
