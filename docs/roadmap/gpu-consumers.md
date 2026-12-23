# Operations for GPU consumers

[Styx](https://github.com/h3xc4t/styx) is a GPU platform that will use charon
for all its I/O. It needs one thing charon does not have: read-only file views
that a device can read.

Status: planned, no code yet.

Already covered: [readiness and GPU
fences](../quirks.md#readiness-and-fences) (`PollReady`, `FenceWait`), reads into mapped GPU memory through
[`ExternalHostMemory`](../buffer-allocation.md#backings), DMA-BUF import,
vectored reads, `FsSync` and `RenameAt`.

## Order

1. The macOS driver test, then read-only views.
2. V4L2 stays out until a consumer has a decoder.

## 1. Read-only file views

A GPU can read a mapped file without a copy if its driver imports the mapping as
host memory. In styx's measurement on an Apple M5 this ran at 58 GB/s, against
about 20 GB/s for reads into GPU memory.

[`MemMap`](../quirks.md#files-mapped-into-a-reservation) cannot provide this
today. A `KernelOnly` view is always mapped readable and writable, so a file
opened read-only is refused on every system with file views, and a stray device
write could change the file. A CPU-visible view on kqueue systems and illumos
also wires every page.

**Test first:** import a read-only shared mapping through
`VK_EXT_external_memory_host` on Apple silicon, on KosmicKrisp and MoltenVK. If
the driver refuses it, stop and redesign this step. The rest of it depends on
that result.

**Design**

- `MemMap` gains a read-only mode for `KernelOnly` reservations. The writable
  mode stays the default.
- The mode covers Linux, Apple systems, the BSDs, illumos and Windows, because
  they share the restriction. Only macOS has a GPU consumer today, so the device
  tests run there.
- Pages are not wired. `MemAdvise(WillNeed)` is a hint to load them.
- Lending a view to a device builds on `Granule::Taken`, which already makes an
  unmap fail with `Busy` while a slice is held. New is a lease that exposes the
  address and length and returns the granules when dropped.
- Creating a lease is `unsafe` (T2). The caller vouches that the file neither
  changes nor shrinks, and that the device has finished before the lease is
  dropped.
- Unix systems with fixed replacement keep `Quirks::MAP_MAY_LOSE_GRANULES`
  ([Q7](../quirks.md#q7-file-map-or-unmap-may-lose-granules)).

**Acceptance**

- [ ] A regular file opened read-only maps into a `KernelOnly` reservation with
  read-only protection. The writable mode is unchanged.
- [ ] A read-only view is refused as the destination of a read or receive before
  any side effect.
- [ ] Unmap returns `Busy` while a lease exists, and teardown with a live lease
  leaves the memory mapped.
- [ ] `MemAdvise(WillNeed)` accepts the view. Its `u32::MAX` byte limit is
  documented, so larger files take several calls.
- [ ] Tests cover success, refusal and teardown on each system listed above.
- [ ] On Apple silicon with 16 KiB pages, a GPU read through the imported view
  matches the file.
- [ ] The quirks and coverage catalogues record the tier, the promises and the
  tests.

## 2. V4L2 requests: not part of this plan

The Raspberry Pi's HEVC decoder is reachable only through `RawIoctl` (T3). A
typed form does not fit one operation: `VIDIOC_QBUF` returns at once, while the
driver keeps the buffer until `VIDIOC_DQBUF`. Charon returns a buffer when its
operation completes, so ownership would have to span two operations.

The consumer can wait for finished requests with `PollReady` and the priority
interest. Whether typed requests belong in charon is decided once a consumer has
a decoder.

## Finished when

- [ ] Step 1 is merged, with every command in `AGENTS.md` clean and
  native runs recorded.
- [ ] Device tests that no local machine can run are listed in
  [#42](https://github.com/h3xc4t/charon/pull/42).
- [ ] This file is removed and the catalogues describe what shipped.

## Known and open

- macOS arm64 maps a file opened `O_RDONLY` shared and read-only, and refuses a
  read-write mapping with `EACCES`. Linux x86_64 refuses the read-write one the
  same way.
- It is not verified that any macOS driver imports a read-only mapping.
- The M5 figures come from styx, on MoltenVK with a warm page cache.

[Coverage](../coverage.md) · [Quirks](../quirks.md) · [Buffer
allocation](../buffer-allocation.md)
