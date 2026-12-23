# Operations for GPU consumers

Status: planned. A GPU engine built on Charon streams 64 KiB chunks between
files and GPU memory and waits for GPU work and I/O in one loop. This plan
owns the operations that such a consumer lacks.

Reads into mapped GPU memory
([`ExternalHostMemory`](../buffer-allocation.md#backings)), DMA-BUF import,
vectored reads, `FsSync` and `RenameAt` already exist and are not part of it.

## 1. Read-only file views on macOS

The GPU can read a mapped file without a copy if the driver imports the
mapping as host memory. [`MemMap`](../quirks.md#files-mapped-into-a-reservation)
comes close, but on kqueue systems:

- it refuses a file that is not open for reading and writing, while the
  consumer's files are immutable and may not be writable;
- a `KernelOnly` view is always mapped writable, so a stray device or kernel
  write would change the file;
- a CPU-visible view wires every page with `mlock(2)`, which a file of
  several gigabytes cannot afford;
- it needs `Quirks::MAP_MAY_LOSE_GRANULES`, because a fixed replacement can
  fail after removing the old mapping.

Acceptance:

- [ ] Map a regular file opened read-only into a `KernelOnly` reservation,
  with read-only protection and without wiring. Keep the writable route.
- [ ] Refuse the view as a destination for reads and receives before any side
  effect.
- [ ] Define how a consumer lends the view's address to a device. The
  granules stay `Busy` until the consumer returns them, so an unmap cannot
  race with the GPU.
- [ ] State the caller's obligation that the file neither changes nor shrinks
  while a device can read it, and its tier.
- [ ] Load the pages before the device touches them: verify that
  `MemAdvise(WillNeed)` accepts such a view, and document that it is a hint.
- [ ] Decide whether a map that needs no fixed replacement can avoid Q7.
- [ ] Verify on Apple silicon with 16 KiB pages: import through
  `VK_EXT_external_memory_host` from a read-only mapping, a GPU read that
  matches the file, unmap refused while lent, and teardown with a view alive.

It is not verified that the driver accepts a read-only mapping. Test that
first; if it refuses, the first item needs a private mapping or a different
design.

## 2. Readiness of a foreign descriptor

A GPU driver on Linux exports the completion of its work as a `sync_file`
descriptor. It becomes readable in `poll(2)` but has no data to read, so
`Read` cannot wait for it. Charon uses `IORING_OP_POLL_ADD` and epoll
internally and exposes no operation for it. The consumer therefore needs a
second waiting thread, or polls.

Acceptance:

- [ ] Add a one-shot operation that completes when a descriptor reports the
  requested readiness, with typed interests for readable, writable and
  priority. A V4L2 decoder signals finished requests with priority.
- [ ] Transfer no data and change no descriptor state, `O_NONBLOCK`
  included.
- [ ] Report error and hang-up conditions as part of the result. A
  `sync_file` whose GPU work failed still counts as signalled.
- [ ] Run on io_uring and epoll. Refuse descriptors that cannot be polled,
  such as regular files, before admission.
- [ ] Support cancellation, `LinkTimeout` where native, and use as the
  predecessor of a write in a graph, so that a result can be saved as soon as
  the GPU has finished it.
- [ ] Test with an `eventfd` and a pipe on every Linux primary, and with a
  `sync_file` from a real driver.
- [ ] Decide on kqueue separately. macOS has no fence descriptors, so the
  consumer does not need it there.

## 3. Video decoder devices (later)

Raspberry Pi boards decode HEVC through the stateless V4L2 interface. Today
only `RawIoctl` reaches it, which is tier 3 because the driver's use of the
argument is opaque. `VIDIOC_QBUF` hands a buffer to the driver until
`VIDIOC_DQBUF` returns it, which fits the engine's buffer ownership.

- [ ] Decide whether typed V4L2 requests belong in Charon or in the consumer
  on top of operation 2. Do not start before the consumer has a decoder.

## Order

1. Readiness, because everything the consumer does on Linux can use it.
2. Read-only views, after the driver test above.
3. Video, once a consumer exists.

[Coverage](../coverage.md) · [Quirks](../quirks.md) · [Buffer allocation](../buffer-allocation.md)
