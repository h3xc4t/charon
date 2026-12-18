# Spawn child processes as operations

## Implementation and acceptance

- [ ] Add a `Spawn` operation that starts a child from an engine-owned program path, argument and environment blocks, working directory and explicit standard handles, and returns a child handle that cannot race PID reuse. Linux: `clone3` with `CLONE_PIDFD` (optionally `CLONE_INTO_CGROUP`), probed, else `posix_spawn` then `pidfd_open`. FreeBSD: `pdfork`. macOS and other Unix systems: `posix_spawn`, reporting the PID-only race. Windows: `CreateProcessW` with `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` and an optional job object (`PROC_THREAD_ATTRIBUTE_JOB_LIST`). Run it on the blocking pool unless a route is proven bounded and nonblocking.
- [ ] Inherit only the descriptors the operation names; everything else stays close-on-exec. An exec failure is one terminal outcome, with the child already reaped. Feed the returned pidfd, process descriptor or process handle to `WaitChild`, and add signalling through the same handle. Document reaping and `SIGCHLD` disposition; keep any process-wide state in the `ProcessControlBlock`.
- [ ] Test success, exec failure, refused handles, cancellation before and after the child starts, teardown with live children, handle inheritance and the probe fallbacks on Linux, FreeBSD, macOS and Windows.

Thread creation stays with std: one engine per thread, and the engine's own workers start through `std::thread::Builder::spawn`.

Update the affected coverage, options and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
