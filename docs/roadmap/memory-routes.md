# Portable reservations and registered memory

Reservations and slabs extend by platform. Per-driver memory registration
stays in the corresponding driver plan.

The [quirks catalogue](../quirks.md) defines Q7 and Q15 and records each
refusal with its platform evidence:
[advice](../quirks.md#memory-advice-on-part-of-a-page-or-on-pinned-pages)
and [file mappings](../quirks.md#files-mapped-into-a-reservation).
[Coverage](../coverage.md) classifies each route.

## Windows

The pool routes `MemAdvise(WillNeed)` through `PrefetchVirtualMemory`
over whole accessible pages and leaves the caller's bytes unchanged.
Every other advice mode returns the buffer with `Unsupported`; planned
T1 opt-ins open `DontNeed` and `Populate*` where they break a promise.
`windows_prefetch_preserves_bytes_and_refuses_invalid_advice` pins the
prefetch and every refusal.
`windows_reservation_access_tracks_commit_decommit_and_live_slice`
commits, refuses decommit under a live slice, decommits and recommits.
Both pass natively in debug and release on Windows Server 2025 x64.
[PR #42](https://github.com/h3xc4t/charon/pull/42) tracks Windows ARM64.

## kqueue systems

Decommit by fixed replacement needs Q15 and is refused by default.
Mapping and unmapping regular files in `KernelOnly` reservations needs
Q7. Both check access before replacement, keep live slices, and poison
the affected granules on an ambiguous native error. CPU-visible file
mappings are refused, vouched or not, until the planned T2 route that
wires every page with `mlock(2)` lands.

The decommit and file-mapping fixtures, such as
`kqueue_decommit_replaces_one_granule_and_preserves_its_neighbour` and
`kqueue_file_mapping_round_trip`, pass natively in debug and release on
arm64 macOS and FreeBSD. The address-limit poisoning tests in
`tests/kernel/freebsd/engine.rs` pass on FreeBSD. On FreeBSD 15.1 amd64
the library tests pass in both profiles, including
`kqueue_file_mapping_refuses_cpu_visible_reservations`, which macOS has
not run. PR #42 tracks Intel macOS and DragonFly.

## Sparse model

`vm::sparse` models sparse binding, flush and invalidate with metadata
outside the managed memory. Binding leaves bytes uninitialized. Flush
makes host writes available to the device. Invalidate makes device
writes available to the host. Admission holds the whole span until a
matching terminal completion; an unknown outcome poisons it. No driver
routes the model yet; see [architecture](../architecture.md).

Unit tests cover table edges, stale and mismatched completions,
overlapping spans and cancellation effects, and pass under Miri. Kani
proves read admission, atomic range admission and completion, and
refusal on pending and poisoned granules; a broken refusal fails the
last proof.

[Architecture](../architecture.md) · [Options](../options.md) · [Quirks](../quirks.md) · [Verification](../verification.md)
