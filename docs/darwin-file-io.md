# Darwin asynchronous file I/O

The Darwin file I/O interfaces, which one charon uses, and the routes still
planned. The shipped route's contract is in
[quirks](quirks.md#kernel-aio) and [coverage](coverage.md).

## POSIX AIO completion paths

| Interface | Availability | Engine wait group |
| --- | --- | --- |
| `aio_read`, `aio_write`, `aio_fsync` with `SIGEV_KEVENT` | macOS 26 and later. Shipped as `DarwinPosixAio`, probed with descriptor -1 at startup. | Registered. An AIO kqueue attached to the primary with `EVFILT_READ`. |
| `aio_readv`, `aio_writev` with `SIGEV_KEVENT` | macOS 26 and later. Shipped for `ReadvDirect` and `WritevDirect` in `DarwinPosixAio`, probed by `dlsym` and descriptor -1 (`EBADF`); declined to the pool where missing. | Registered, using the same AIO kqueue. |
| `lio_listio(LIO_NOWAIT)` with group `SIGEV_KEVENT` | Evaluated and not used. On macOS 27.3 `EVFILT_LIO` consumes all jobs in the group and reports only the last item's `(errno, bytes)` in `kevent64_s.ext[0..2]`, so `aio_return` returns `-1` (`EINVAL`) and individual byte counts are lost. | Not used; requests submit individually. |
| POSIX AIO with `SIGEV_SIGNAL` | macOS before 26. Shipped behind `unsafe ProcessControlBlock::claim_aio_signal(Signal)` (T2, [quirks](quirks.md#kernel-aio)). | Registered. Observes the claimed ignored signal via `EVFILT_SIGNAL` plus an `EVFILT_USER` cancellation trigger and reaps finished requests with `aio_error` and `aio_return`. |
| `aio_suspend` | Blocking wait over control blocks. | Requires a wait bridge if used. Prefer the registered paths. |

The [mio-aio README](https://github.com/asomers/mio-aio/blob/master/README.md#platforms)
describes the pre-macOS 26 limitation. The direct kernel completion binding
appears in [macOS 26 XNU](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.1.9/bsd/kern/kern_aio.c#L1502-L1543)
and is absent from [macOS 15 XNU](https://github.com/apple-oss-distributions/xnu/blob/xnu-11417.140.69/bsd/kern/kern_aio.c).
The filter number alone does not establish support. XNU executes the
file requests on its AIO workers and publishes terminal status through
the kernel interface.

`DarwinPosixAio` ships positioned reads and writes, `ReadvDirect` and
`WritevDirect` (when `aio_readv` and `aio_writev` symbols and descriptor -1
probes succeed), and `fsync` through `SIGEV_KEVENT` on macOS 26 and later
(see [quirks](quirks.md#kernel-aio)). Cancellation under `SIGEV_KEVENT`
leaves an accepted request in flight until its normal event. On macOS before
26, where `SIGEV_KEVENT` returns `EINVAL`, `DarwinPosixAio` falls back to
`SIGEV_SIGNAL` if the process claimed a signal with
`unsafe ProcessControlBlock::claim_aio_signal(Signal)` (T2); otherwise the
driver stays inactive and file I/O remains on the pool. The macOS 15 native
check remains open in the
[native kernel checklist](native-kernel-verification.md). The other
interfaces below are evaluated, not planned.

The signal fallback uses AIO's `SIGEV_SIGNAL` (such as `Signal::Io` /
`SIGIO`). Descriptor readiness via `O_ASYNC` and `F_SETOWN` serves a
different interface. `EVFILT_SIGNAL` is treated as a coalesced wake hint:
each drain empties the signal and `EVFILT_USER` cancellation queue first,
scans every bounded live request using `aio_error`, and calls `aio_return`
once for each finished request. `claim_aio_signal` sets the signal's
disposition to `SIG_IGN` and reserves it in the shared
`ProcessControlBlock` for the process lifetime; `SignalWait` rejects any
set containing the claimed signal with `Busy`. Because external code in the
same process could still install a handler or call `sigwait`, the claim is
an `unsafe` T2 opt-in matching NetBSD's `claim_aio_signal`. This wakeup
path does not consume signals with `sigwait`.
See [XNU AIO](https://github.com/apple-oss-distributions/xnu/blob/xnu-11417.140.69/bsd/kern/kern_aio.c)
and [Apple's kqueue manual](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/kqueue.2.html).

## Other public system interfaces

Evaluated and not used:

| Interface | File I/O semantics and fit |
| --- | --- |
| GCD `dispatch_io` | Asynchronous stream or random-access channels over a file descriptor. Regular-file I/O runs in libdispatch's worker path. A callback can publish a result and trigger `EVFILT_USER`, so it belongs in the registered group without a Charon waiting thread. Verify short I/O, cancellation, buffer ownership and bounded teardown before routing it. [libdispatch disk queue](https://github.com/apple-oss-distributions/libdispatch/blob/2361ffb78a76f7ee488cd052eb0bc5c767118bf9/src/io.c#L2139-L2228) |
| Metal 3 Fast Resource Loading | Asynchronous reads from URL-opened `MTLIOFileHandle` into CPU memory or Metal resources. A completion callback can wake kqueue. Its public API omits the initialized byte count. A local read across EOF returned success and left the final byte untouched. Keep it outside general `Read` routing. [Apple Metal resource loading](https://developer.apple.com/documentation/metal/resource-loading?language=objc) |
| Carbon File Manager `PBReadForkAsync` and `PBWriteForkAsync` | Deprecated asynchronous APIs using fork references and parameter blocks. Their handle model is outside Charon's registered-descriptor contract. [Apple File System Performance Guidelines](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/FileSystem/Articles/FilePerformance.html) |
| Foundation `FileHandle.AsyncBytes`, read notifications and Swift async wrappers | High-level byte iteration, notifications or scheduling, without a public positioned operation completion contract suitable for the engine. [Apple FileHandle](https://developer.apple.com/documentation/foundation/filehandle) |
| kqueue vnode/read/write filters, FSEvents, poll/select and descriptor SIGIO | Readiness or file change notifications. They do not complete a submitted regular-file transfer or report its initialized byte count. [Apple kqueue manual](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/kqueue.2.html) |
| `mmap`, read-ahead hints and `msync(MS_ASYNC)` | Page-fault handling, cache hints or deferred writeback, without a per-request transfer completion. [Apple msync manual](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/msync.2.html) |
| `sendfile`, `copyfile` and APFS clone operations | Specialized synchronous transfer or copy operations, without a generic file completion queue. |
| IOKit, DriverKit, FSKit, File Provider and Disk Arbitration | Driver, partition, provider or device interfaces. Their callbacks do not supply arbitrary registered-descriptor reads, writes and fsync. [FSKit block device resources](https://developer.apple.com/documentation/fskit/fsblockdeviceresource) |

## Verification

Unprivileged probes on macOS 27.2.1, Darwin 27.2.0, XNU
`13432.41.4`, arm64 exercised scalar and vectored file reads/writes,
fsync, a short read, a nested kqueue, grouped list I/O and coalesced
`SIGEV_SIGNAL` notifications. These establish mechanism feasibility.
`tests/kernel/kqueue/engine/kernel_aio.rs` covers scalar and vectored
(`ReadvDirect`/`WritevDirect`, `MAX_IOV`) transfers, short counts, EOF,
declines, cancellation, capacity (`Busy` at the per-process limit),
simultaneous engines, teardown, and the forced `SIGEV_SIGNAL` fallback path
(both unclaimed and claimed states, cancellation via `aio_cancel` +
`EVFILT_USER`, `SignalWait` collision refusal, and stray signal delivery)
on macOS 27.3 arm64 in both profiles. Native macOS 15 verification of the
natural `SIGEV_KEVENT` decline and fallback remains open in the
[native kernel checklist](native-kernel-verification.md).
