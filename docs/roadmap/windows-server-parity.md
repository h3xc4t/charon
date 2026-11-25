# Windows Server test parity

Bring native IOCP and Windows pool test coverage to the level of the Linux primaries, verified on a Windows Server 2025 x64 guest (build 26100, evaluation image) under KVM. The guest uses emulated AHCI storage and an e1000e NIC, OpenSSH for access, an MSVC toolchain at stable and 1.100, and a second disk for NTFS and FAT32 scratch volumes.

## Implementation and acceptance

- [ ] Baseline: run the full suite in debug and release on the Server guest. Record the NT build, CPU, Rust toolchain and filesystems in the [native kernel checklist](../native-kernel-verification.md), and close its Windows Server reruns.
- [ ] Gap list: compare the IOCP and pool (Windows) columns of the [coverage table](../coverage.md) with the Linux columns. For each operation the Linux primaries test, add the matching Windows test or record why the row is Absent or Refused.
- [ ] Shared engine and task tests: run every applicable shared test on IOCP and pool-only, as Linux runs them on io_uring, epoll and pool-only. Cover success, refusal, stale IDs, exhaustion, cancellation and teardown.
- [ ] Record each Windows-specific errno or status a test depends on in the [quirks catalogue](../quirks.md) with the build it was observed on.

Report native execution separately from cross-target checks.

[Coverage](../coverage.md) · [Native kernel checklist](../native-kernel-verification.md)
