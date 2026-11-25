# Windows Server test parity

Bring native IOCP and Windows pool test coverage to the level of the Linux primaries, verified on a Windows Server 2025 x64 guest (build 26100, evaluation image) under KVM. The guest uses emulated AHCI storage and an e1000e NIC, OpenSSH for access, an MSVC toolchain at stable and 1.100, and a second disk for NTFS and FAT32 scratch volumes.

## Implementation and acceptance

- [x] Baseline: the full suite, the `charon_hazmat` pass and native Clippy run in debug and release on Windows Server 2025 Standard Evaluation 10.0.26100 x64 (Rust 1.100.0 MSVC, NTFS and FAT32 scratch volumes). Results are in the [native kernel checklist](../native-kernel-verification.md).
- [ ] Gap list: compare the IOCP and pool (Windows) columns of the [coverage table](../coverage.md) with the Linux columns. For each operation the Linux primaries test, add the matching Windows test or record why the row is Absent or Refused.
- [ ] Shared engine and task tests: run every applicable shared test on IOCP and pool-only, as Linux runs them on io_uring, epoll and pool-only. Cover success, refusal, stale IDs, exhaustion, cancellation and teardown. `engine::shared_tests` runs the descriptor-free contracts (wakeups, `Timeout`, cancellation, graph cancellation) on every platform. `engine::windows_tests` covers registered files at offsets, the disk offset refusal, overlapped pipes on IOCP, the pool's pipe refusal, cancellation, unregister while in flight, stale IDs, teardown with a pending read, direct I/O and its misaligned refusal. Open: vectored direct transfers, `FsSync`, `MemCopy`, `VmCommit` and `VmDecommit` on the pool, capacity exhaustion, `Transfer`, and `Send` and `Recv`, which wait for Windows socket registration.
- [ ] Record each Windows-specific errno or status a test depends on in the [quirks catalogue](../quirks.md) with the build it was observed on.

Report native execution separately from cross-target checks.

[Coverage](../coverage.md) · [Native kernel checklist](../native-kernel-verification.md)
