# Windows Server test parity

Bring native IOCP and Windows pool test coverage to the level of the Linux primaries, verified on a Windows Server 2025 x64 guest (build 26100, evaluation image) under KVM. The guest uses emulated AHCI storage and an e1000e NIC, OpenSSH for access, an MSVC toolchain at stable and 1.100, and a second disk for NTFS and FAT32 scratch volumes.

## Implementation and acceptance

- [x] Baseline: the full suite, the `charon_hazmat` pass and native Clippy run in debug and release on Windows Server 2025 Standard Evaluation 10.0.26100 x64 (Rust 1.100.0 MSVC, NTFS and FAT32 scratch volumes). Results are in the [native kernel checklist](../native-kernel-verification.md).
- [x] Gap list: every operation native on IOCP or the Windows pool in the [coverage table](../coverage.md) has a native Windows test. `ResolveDns` and `RawIoctl` run in `sys::iocp` and `tests/integration/windows/windows_device_control.rs`; refused and planned rows stay refused intact.
- [x] Shared engine and task tests: `engine::shared_tests` runs the descriptor-free contracts (wakeups, `Timeout`, cancellation, graph cancellation, a full engine's `Busy`) on every platform. `engine::windows_tests` runs on IOCP and pool-only: registered files at offsets, the disk offset refusal, overlapped pipes on IOCP and the pool's refusal of them, cancellation, unregister while in flight, stale ids, teardown with a pending read, direct and vectored direct I/O with their alignment refusals, `FsSync`, `Transfer` between files and buffers, `VmCommit` and `VmDecommit`, and a real Ctrl-Break ending a `SignalWait`.
- [x] `Send` and `Recv` through IOCP: `engine::windows_tests` registers IPv4 and IPv6 loopback TCP sockets and covers the round trip, the peer's close, a cancelled receive, unregister while busy, stale ids, teardown with a pending receive and the pool's refusal.
- [x] Windows-specific codes the tests depend on are in the [quirks catalogue](../quirks.md) with the build they were observed on (`WSAHOST_NOT_FOUND` for an unanswered lookup, Q5).

Report native execution separately from cross-target checks.

[Coverage](../coverage.md) · [Native kernel checklist](../native-kernel-verification.md)
