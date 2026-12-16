# Darwin asynchronous file I/O

The Darwin file I/O interfaces, which one charon uses, and the routes still
planned. The shipped route's contract is in
[quirks](quirks.md#kernel-aio) and [coverage](coverage.md).

## POSIX AIO completion paths

| Interface | Availability | Engine wait group |
| --- | --- | --- |
| `aio_read`, `aio_write`, `aio_fsync` with `SIGEV_KEVENT` | macOS 26 and later. Shipped as `DarwinPosixAio`, probed with descriptor -1 at startup. | Registered. An AIO kqueue attached to the primary with `EVFILT_READ`. |
| `aio_readv`, `aio_writev` with `SIGEV_KEVENT` | Verified on macOS 27.2.1. Probe symbols and behavior independently. | Registered, using the same AIO kqueue. |
| `lio_listio(LIO_NOWAIT)` with group `SIGEV_KEVENT` | Verified on macOS 27.2.1. Batch path with one result per request after the group finishes. | Registered via `EVFILT_LIO`. Probe separately and verify partial admission before routing batches. |
| POSIX AIO with `SIGEV_SIGNAL` | Available on older macOS. Proposed default-off process-signal reservation. | Registered. Observe a reserved signal through `EVFILT_SIGNAL` without a waiting thread. |
| `aio_suspend` | Blocking wait over control blocks. | Requires a wait bridge if used. Prefer the registered paths. |

The [mio-aio README](https://github.com/asomers/mio-aio/blob/master/README.md#platforms)
describes the pre-macOS 26 limitation. The direct kernel completion binding
appears in [macOS 26 XNU](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.1.9/bsd/kern/kern_aio.c#L1502-L1543)
and is absent from [macOS 15 XNU](https://github.com/apple-oss-distributions/xnu/blob/xnu-11417.140.69/bsd/kern/kern_aio.c).
The filter number alone does not establish support. XNU executes the
file requests on its AIO workers and publishes terminal status through
the kernel interface.

The first route ships as `DarwinPosixAio`: positioned reads and writes and
`fsync` through `SIGEV_KEVENT` (see [quirks](quirks.md#kernel-aio)).
Cancellation leaves an accepted request in flight until its normal event.
It has only cross-target checks so far; the native macOS 26 run and the
macOS 15 decline check are open in the
[native kernel checklist](native-kernel-verification.md). Planned:
`aio_readv` and `aio_writev` for the vectored direct kinds, grouped
`lio_listio` submission, and the older-macOS signal fallback below.
The other interfaces are evaluated, not planned.

The signal fallback uses AIO's `SIGEV_SIGNAL`, including `SIGIO` if
reserved. Descriptor readiness via `O_ASYNC` and `F_SETOWN` serves a
different interface. Treat `EVFILT_SIGNAL` as a coalesced wake hint.
Consume it first, scan every bounded live request using `aio_error`,
and call `aio_return` once for each terminal request. Reserve an ignored
signal across the process through the shared `ProcessControlBlock`,
reject collisions with `SignalWait`, and leave the disposition alone.
XNU can post a signal after the request has already been reaped. Keep the
reservation for the process lifetime unless a barrier proves notification
quiescence. A named T1 gate can cover the process signal behavior (P10) if
the reservation and disposition are enforced. An API that relies on the
caller to uphold an unenforceable process-wide state obligation requires
unsafe T2. This wakeup path does not consume signals with `sigwait`.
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
`tests/kernel/kqueue/engine/kernel_aio.rs` covers admission, EOF,
declines, cancellation, teardown and the macOS 15 decline; it still needs
a native macOS 26 run, plus simultaneous engines. Test both states of any
signal opt-in, including late notifications and reservation collisions.
