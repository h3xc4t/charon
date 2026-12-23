# Redox asynchronous scheme rings (planned)

Redox's ring API establishes an asynchronous session with an individual
userspace scheme. The application and scheme share the submission queue,
completion queue and data pool. RamFS and NVMed have demonstrated the
interface. The filesystem containing a descriptor can differ from the
underlying block-device scheme, so eligibility is per scheme and descriptor.
Use the [Redox ring project summary](https://www.redox-os.org/news/nlnet-rb-summary/)
and the matching SDK and scheme source to establish the actual ABI.

## Status

No backend is possible yet. Checked against the server image of 2026-12-18 (build
620), the December 19 SDK, and the relibc, `redox-rings` and `base` sources of
2026-12-22:

- **No scheme serves rings.** `redox_ring_queue_init_with_path` returns
  `EOPNOTSUPP` for files on RedoxFS and for the `memory`, `shm`, `null`, `rand` and
  `tcp` schemes, and `EINVAL` for `pipe` and `uds_stream`. Upstream RamFS and the
  block drivers link `redox-rings`, but the image has no `ramfs` program and its
  disk scheme is not visible to the test user.
- **The C API can only block.** `redox_ring_wait_cqe` waits on a futex with no
  deadline. There is no call that polls, no descriptor to register with the event
  scheme and no cancel. An engine could not poll the ring, and teardown could wait
  forever for a scheme that stopped answering.
- **The polling API is not on crates.io.** The `redox-rings` crate is a git
  dependency, which a published crate cannot have.

Start when an image has a scheme with rings and either the C API can poll or report
completions through a descriptor, or `redox-rings` is published. The protocol has
only positioned reads and writes, through a pool buffer.

## Implementation

- Inventory current `redox-rings`, relibc ring API and scheme protocols in a
  matching Redox image. Probe initialization using
  `redox_ring_queue_init_with_path`, supported operations and file registration.
  Record scheme versions and refusal codes. Verify RamFS first, NVMed only
  through a disposable device. Treat unsupported schemes as normal fallback.
- Introduce a `RedoxRing` completion backend before `RedoxEvent` in routing
  priority. Eagerly initialize enabled sessions where their scheme can be
  identified and safely probed at startup, and admit scheme-specific file
  registrations transactionally. Keep the primary event scheme and pool
  independently selectable. Confirm whether optional ring notification pipe
  fds can be monitored by `/scheme/event`. Use native integration where
  available and a scoped wait bridge only where the API exposes a futex-only
  blocking wait that can be interrupted for teardown.
- Map queues and buffer pool with validated sizes, alignment, offsets and
  integer ABI fields. Use fallible startup allocation for session, slot,
  CQ and buffer accounting. Match shared-memory atomic publication barriers
  to the upstream protocol. Reject unsupported ABI versions.
- Begin with positioned storage reads and writes through registered files
  and ring-owned buffers. Inventory other scheme operations, including sync,
  vectored I/O, namespace operations and raw device commands, before adding
  coverage. Private registration, queue and notification commands remain
  engine internal. Keep ordinary buffers on their existing routes unless
  a copy or native registration contract is explicitly established.
- Retain buffers, registrations and requests until terminal completion. A
  scheme shares memory as another userspace process, so its trust and
  mutation guarantees must satisfy the `KernelSource` contract and P1–P10.
  Do not construct Rust references to memory that the scheme may mutate.
  Validate returned counts, cookies and buffer offsets before exposing them.
  Classify trust assumptions and any weaker route through the existing T1–T4
  opt-in rules. No default route may require the caller to trust arbitrary
  scheme-provided pointers, ownership or initialized bytes.
- Reserve SQ/CQ capacity and buffer ranges before publishing. Report Busy
  without spill or side effects. Carry slot and generation in the SQE
  user data if supported, or maintain a bounded translation table. Handle
  short transfers, errors, duplicate/stale CQEs and queue wrap. Determine
  cancellation support and whether teardown proves scheme quiescence. Keep
  mappings and descriptor ownership until that proof, including on daemon
  failure or disconnect.

## Verification

- Native matching SDK/guest, with cross-target Clippy and coverage tables.
  Probe RamFS success and ordinary RedoxFS refusal, and any newly supported
  schemes. Verify native and futex-only wake integration paths individually.
- Test explicit offsets, initialized prefixes, partial/error outcomes,
  backpressure, stale and duplicate completion, wrap, multiple sessions,
  cancellation races, descriptor release, teardown and scheme death.
  Use Kani/loom for pure bounds, cookie and publication invariants where
  applicable. Exercise default refusal and every opt-in separately.
- Measure latency, throughput, copies and syscall frequency against the
  event/pool implementation. Record native hardware versus emulated timing
  separately, including NVMed tests requiring a disposable device.
