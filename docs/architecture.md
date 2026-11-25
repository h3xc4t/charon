# Charon architecture

Charon is a completion-based syscall router. An engine accepts a typed operation,
selects a backend that can honour it, and returns the operation's resources in
a terminal completion. Each engine belongs to one thread. All engines in a
process borrow the same caller-owned `ProcessControlBlock`.

## Contract

Promise IDs are stable. The default configuration keeps all ten. Each opt-in
names its exceptions and the caller's obligations in [Operating-system quirks](quirks.md).

| ID | Guarantee |
|---|---|
| P1 | Safe calls preserve Rust memory safety. No live reference aliases a foreign writer. Memory stays valid while a backend can reach it. Only an explicit unsafe opt-in may transfer a safety obligation. |
| P2 | Each accepted single-shot operation yields exactly one terminal completion, in arbitrary order. Rejection yields none. Streams use a separate item and terminal-event API. |
| P3 | Immediate rejection returns the original operation or graph intact. Exhausted capacity yields `Busy`, stale registrations yield `BadDescriptor`, and unavailable routes yield `Unsupported`. |
| P4 | Every resource outlives its last native access. Teardown drains work and joins workers, including during unwinding. When quiescence cannot be established, retain the affected memory indefinitely. |
| P5 | Admission reserves space for terminal results, including cancellation, wakeups, zero-copy notifications and multishot headroom. Report effective capacity to the caller. |
| P6 | The engine thread performs bounded work apart from explicit waits. Inline accepts only targets known to finish promptly. Readiness drivers check nonblocking status or bound transfers using the platform's guarantees. A blocking kqueue descriptor needs exclusive access or nonblocking mode if another reader can drain it. |
| P7 | Check access mode before a readiness wait. A transfer incompatible with the descriptor fails immediately. |
| P8 | Workers accept terminating work by default. Operations that may block indefinitely require a documented opt-in. |
| P9 | Permanent associations require explicit registration, including Windows pipes and sockets attached to an IOCP. |
| P10 | Execute the requested semantics, including the mechanism when named. Reject incompatible inputs and unavailable routes. Any weaker route requires an explicit opt-in. |

### Outcomes and limits

`TerminalOutcome` distinguishes success, cancellation and failure. Preserve the
raw OS error and report known byte counts, committed effects, partial loss or
uncertainty. A sequential source may lose bytes already consumed when its sink
fails. A seekable source can retry at the same offset.

Readiness and timers can withdraw pending waits without effect. IOCP uses
`CancelIoEx` and the completion packet's byte count. io_uring cancellation
races the real result. An interrupted operation with uncertain effects keeps
that uncertainty. A linked timeout terminates when its deadline or bounded
operation ends. A zero-copy send holds its buffer through the release
notification. The pool can withdraw a queued job. Started copies run to
completion. Dropping a ticket never releases in-flight memory.

An internal quota rejects at submission. A system limit yields `LimitReached`
with `NoEffect` only when the route can guarantee this result. Refuse routes
that can damage state at a limit unless a documented opt-in accepts it. Keep
file-size signal disposition explicit. See [limits and signal policy](quirks.md).

## Engine and routing

`Engine::scope` sets up slots, queues, registered files and reservations,
handoff buffers, graph records, repeaters, workers and the primary driver's
notifier. Allocation budgets follow the configured capacity. The kernel may
reduce effective capacity. Keep allocator metadata in host memory. Index
driver state by slot and validate its generation on every completion.

`submit` starts work eagerly. Reserve a slot before offering work. A driver
may decline only before any side effect. Backpressure from a full driver
returns the operation. `queue`, `flush` and `submit_chain` batch operations
that carry no short descriptor borrow. `reap` collects completions and
`wait` also blocks. `Remote` wakes the engine across threads. Workers post
results before notifying, and the engine resets the notifier before draining.

`OP_BACKEND_TABLE` intersects the operation's candidate mask with the enabled,
implemented, successfully probed backends. Visit bits in priority order.
Inline handles bounded work during submission. One primary owns the wait
(io_uring or epoll on Linux, kqueue on Apple/BSD, IOCP on Windows). Optional
Rayon handles large memory copies ahead of the scoped blocking pool. A failed
environmental probe permits the next route. Reject an impossible configuration.
`active_backends` and `supports` expose the result. The [coverage matrix](coverage.md)
records native, planned, refused and absent routes and their opt-in tiers.

A completion cookie encodes slot and generation. Decode kernel ABI data
through integer layouts and reject unknown discriminants before constructing
typed values. Reserve io_uring completion space for up to three entries per
single-shot operation plus wakeup polls. Stream bursts require their own
headroom. Probe opcodes before use and retain fixed descriptors or buffers
until their last dependent operation ends.

The process block caches hardware capabilities and owns cross-engine socket
mode accounting, signal state and OS startup state. With the Rayon feature,
scope startup initializes or adopts the process-wide Rayon pool. Its tasks
must finish before borrowed buffers leave scope. Hardware capability probes
record actual support. Protocol offloads also require per-descriptor checks.

## Ownership and memory

Operation slots own paths, addresses, output buffers, kernel-accessible
memory and descriptor references until completion. A driver that acts after
submission persists the descriptor. `Close` consumes its descriptor, returning
it only when cancellation established that close never started.

`IoBuf<S, St>` separates source and ownership state. In-flight buffers stay
private. `OpaqueSource` permits backing without a CPU address. `KernelSource`
provides a kernel address and protection. `HandleSource` names an object
range by descriptor. CPU reads require initialized memory with no concurrent
writer. CPU writes require exclusive writable access. Pass kernel-only ranges
as raw addresses. Buffer sets use a closed enum-like type list. Fixed-buffer
registration and fixed-file indices are internal lowerings.

A slab owns its allocation and free-list metadata. A `Reservation<A>` owns
address space and tracks the mapping state of each granule. Operations on a
registered range reserve the granules before submission and settle them on
completion. Align commit, decommit and advice to the affected granules. Restrict
CPU views according to the reservation's access type and backing. Mapping an
arbitrary file for CPU access requires the caller's unsafe `Vouch` guarantee.
Keep pinning, failed replacement and neighbouring-page effects explicit in
the [VM quirks](quirks.md).

A held slice or pending change excludes another change to the same granules.
Commit populates by default. On Linux, validate a file mapping at a temporary
address before moving it onto the reservation. After a failed move, establish
whether the original reservation survived or reserve again without replacing
another mapping. Poison granules whose ownership remains uncertain and
exclude them from reuse or release.

Registered resources carry an engine brand, a generation and a sealed kind
(seekable, sequential, datagram, listener or directory). Registration records
capabilities, offset semantics and any blocking-mode change. The final
registration restores the original mode when required. Tickets and VM IDs
also carry the brand. Detach/adopt moves an eligible registered descriptor or
portable unsubmitted operation between engines. A detached descriptor retains
its mode claim until adoption or drop. Cross-process descriptor passing has
separate ownership and transport requirements. See [sockets](sockets.md).

## Transfers and platform operations

`Transfer` names two endpoints and a maximum length. Registered descriptor
kinds determine offsets. Use read/write, socket send/receive, file-range copy
or pipe splice where the endpoint pair and backend permit. Otherwise a
descriptor pair can lease a bounded handoff buffer for a read followed by a
write. Hold both ends through the second step. Report unwritten bytes consumed
from a sequential source. Buffer-to-buffer copies validate CPU access on both
ends and the full requested length. Inline copies up to 4 KiB. Larger copies
use Rayon when active or the blocking pool. Both buffers return to the caller.

Direct I/O validates address, file offset, length and transfer limits using
`DirectAlign`. Vectored requests support up to `MAX_IOV` segments. Fixed
vectors require compatible pinned storage. Windows scatter/gather uses the
system's page-list constraints. Mechanism-specific operations such as
`SendZeroCopy`, `Splice` and `Tee` can only use their named mechanism.

Apple and BSD use kqueue for readiness and the blocking pool for filesystem
work. On macOS, the deployment target must support per-send `MSG_NOSIGNAL`
(macOS 11 or later). The socket's `SO_NOSIGPIPE` and process disposition stay
under caller control. Nonblocking datagram transfers use the caller's length,
independent of kqueue's readiness byte estimate. FreeBSD blocking pipe writes
are capped at 512 bytes to avoid waiting for a reader in the direct-write path.

Apple `FsSync` requests `F_FULLFSYNC`, including data-only sync. A failed
flush has uncertain effect. Kqueue targets obtain basic metadata through
`fstatat`, or `fstat` for an empty path naming the descriptor. Linux `Statx`
decodes only fields marked valid by the kernel.

**Fallocate.** Linux io_uring and the pool support `Reserve`, `ReserveKeepSize`,
`PunchHole` and `ZeroRange`. Apple supports `PunchHole` through `F_PUNCHHOLE`.
Reject a range ending beyond `i64::MAX` before submission. A filesystem failure
can affect part of the range.

**Planned FreeBSD allocation slice**

Add `Fallocate(Reserve)` for writable regular files on the FreeBSD
blocking pool. A FreeBSD 15.1 probe allocated blocks and grew the file
on UFS. On the tested ZFS dataset, the same call returned `EOPNOTSUPP`.
[FreeBSD `posix_fallocate(2)`](https://man.freebsd.org/cgi/man.cgi?query=posix_fallocate&sektion=2&manpath=FreeBSD+15.1-RELEASE).

1. Reuse `Work::Fallocate`, the checked signed-offset range, and the pool's
   descriptor retention. Call `rustix::fs::fallocate` with empty flags on
   FreeBSD, where rustix calls `posix_fallocate`. Complete success as
   `Completed(0)`. Decline `ReserveKeepSize`, `PunchHole`, and `ZeroRange`
   at submission on FreeBSD, returning each operation intact.
2. Surface filesystem refusal through the existing OS error mapping and
   retain the raw error code. Older FreeBSD releases can report `EINVAL`
   for an unsupported filesystem. Preserve the distinction wherever the
   kernel exposes it. Keep `Uncertain` for failures that can follow partial
   allocation. Verify that `EFBIG` leaves the file unchanged before advertising the
   route, including whether the kernel checks the whole request before
   changing block allocation or file length.
3. Update the coverage table, `Engine::supports`, and `docs/coverage.md`
   for the FreeBSD pool route. Keep its availability explicit within the
   shared BSD column. Record the verified filesystem and limit behaviour
   in `docs/quirks.md`.

Run the engine tests on native FreeBSD with UFS and ZFS fixtures. On UFS,
verify growth, allocated blocks, zero reads from newly allocated bytes,
and preservation of existing data. Pin the refusal of the other modes and
out-of-range inputs at submission. On ZFS, verify the filesystem's failure
completion and unchanged file state. Extend the standalone `RLIMIT_FSIZE`
test to pin the error, signal disposition, file length, and allocated block
count on UFS. Exercise the pool with kqueue enabled and with the pool alone.
Run the repository's verification commands and record the runtime and
cross-target results on the draft PR.

Setup on objects the engine creates uses typed portable, family-specific and
OS-specific options. Applying setup to an accepted socket precedes completion.
Close it on setup failure. Descriptor configuration outside engine ownership
belongs to the caller. See [setup options](options.md) and [sockets](sockets.md).

## Signals and name lookups

Block signals before workers start so the intended backend can receive them.
Linux uses signalfd. A kqueue notification still requires consuming the pending
signal. Windows console events use the shared process block and a registered
handler. Signal coalescing and which events reach the default handler depend
on platform policy. The Unix pool can run blocking name resolution only with
the relevant opt-in. IOCP uses asynchronous Winsock lookup and posts the
result to its completion port. See [signal and lookup quirks](quirks.md).

## Graphs and streams

A branded builder produces a bounded DAG. Separate its topological shape from
operands. Sealed ports describe handoff types. Admission reserves slots and
handoff buffers before any node starts. Start a node only after successful
predecessors, except where a verified kernel link enforces the same condition.
Failed or cancelled nodes end their descendants. Release a buffer only when
no holder can run. The planner uses actual engine capabilities and descriptor
properties for copy/splice fusion and compatible vectored chains. Map fused
byte counts and outcomes back to each original node. Preserve Inline priority
and split io_uring links at the supported chain length.

Accept and receive streams keep a slot until the terminal event. io_uring uses
multishot requests and provided buffer rings where supported. Other supported
routes re-arm single-shot requests. Return each receive buffer to its ring or
pool only after its token drops. A zero-byte message can be an empty item.
For stream and sequenced-packet sockets it ends the receive stream. Reserve
completion headroom for other work. Single-shot waits and stream waits have
separate event APIs.

A repeated graph claims its source stream and reserves enough slots and graph
records for its bounded in-flight lanes. Preserve item order at each shared
sink. Keep gated sends out of kernel links that could start them early. Stop
and drain active lanes before delivering the terminal event.

## Layers and verification

The engine owns submission, cancellation, completion and teardown. The
optional future layer translates events to wakes on the engine's thread.
Polling is nonblocking. Executor adapters must preserve eager submission and
use the engine's readiness and wakeup facilities. Keep optional runtimes and
audited crypto/protocol dependencies behind additive features.

Prove pure state transitions and arithmetic with Kani. Exercise kernel claims
with native tests and distinguish execution from cross-target type checking.
Use loom for concurrent state and Miri for Rust-side memory safety. See
[verification](verification.md) for the proof inventory and commands.

## Open work

- Add opt-in raw descriptor controls. A closed per-system command table and
  engine-state guards constrain `RawFcntl`. Unknown commands, raw ioctls and
  io_uring commands need the stronger unsafe gate. Expose portable results
  through typed operations when available.
- Extend typed socket families, ancillary messages and cross-process handle
  transfer. Resolve Bluetooth and VM address portability, non-IP IOCP extension
  support, move-on-success ownership, Windows handle adoption and truncated
  ancillary data. Verify kqueue identity keys for non-IP families beyond the
  tested Unix-domain sockets.
- Verify whether IOCP DNS cancellation can target a recycled lookup handle,
  then settle the required opt-in tier. Current coverage records it as native.
- Complete typed offsets for descriptor operations, bundled operation/resource
  handoff, portable chaining and registered memory on additional systems.
  Candidate drivers include FreeBSD kernel AIO, Linux AIO, Windows RIO and
  IoRing. Each new route must meet the same admission and completion contract.
- Extend protocol routing, kTLS direction-specific lowering, crypto/compute
  graph rewrites, executor adapters and additional native drivers. Probe each
  hardware or kernel service and preserve the operation's guarantees.
- Implement remaining setup hooks, descriptor-producing graph ports and
  operation routes as their platform contracts become verifiable. The
  [coverage matrix](coverage.md) and [option catalogue](options.md) track status.
