# Buffer allocation

## Backings

[`IoBuf`](../src/buf.rs) separates memory ownership, addressing and CPU
access. `OpaqueSource` holds an extent, `HandleSource` names it through an
owned OS descriptor, and `KernelSource` provides a stable address. The
address branch adds `MemorySource`, `CpuAccessible` and `CpuWritable` as
the backing establishes initialization and CPU access. Shared or device
memory reaches CPU-accessible states through the documented T2 vouch.

| Backing | Availability | Contract |
|---|---|---|
| `Heap`, `SlabSlice`, `VmSlice`, `Cons` | Supported targets | Heap allocations, slab granules, reservation slices and buffer sets. Their types determine CPU access. |
| `MemfdRange` | Linux, FreeBSD | Shrink-sealed owned anonymous file or checked descriptor subrange. Optional large-page allocation. |
| `DmaBuf`, `DmaMapping` | Linux | System/CMA heap, udmabuf export or imported DMA-BUF descriptor. Mapping brackets synchronization with START/END. CPU access requires an exclusive T2 vouch. [DMA-BUF UAPI](https://docs.kernel.org/driver-api/dma-buf.html) |
| `SecretMemory` | Linux | Private locked CPU-writable memory, excluded from page pinning. [memfd_secret(2)](https://man7.org/linux/man-pages/man2/memfd_secret.2.html) |
| `Reservation<KernelOnly>::with_read_only_files` | Linux, kqueue systems, illumos, Windows | Files map read-only and are never a transfer's destination. `lend` exposes a span to a device ([views](quirks.md#files-mapped-into-a-reservation)). |
| `Reservation<KernelOnly>::with_dax` | Linux | File mappings require `MAP_SHARED_VALIDATE` and `MAP_SYNC`. [mmap(2)](https://man7.org/linux/man-pages/man2/mmap.2.html) |
| `IoAddressSpace`, `IovaMemory`, `IovaFile` | Linux | IOMMUFD owns an IOAS and anonymous or file-backed IOVA registrations. File mapping depends on the kernel and exporter. [IOMMUFD UAPI](https://docs.kernel.org/userspace-api/iommufd.html) |
| `SharedMemory` | Linux, macOS, BSD, illumos/Solaris, Redox | Zeroed memory behind a descriptor that another process can map. `memfd_create` with a sealed size on Linux and FreeBSD, `shm_open` with the name removed elsewhere. Kernel addresses only: `quic::SharedQueue` reaches the bytes with atomics. |
| `SystemVMemory` | Linux, macOS, BSD, illumos/Solaris | Owner-only segment marked for removal after attachment. ISM/DISM modes on illumos and Solaris. T2 CPU access. [shmat(2)](https://illumos.org/man/2/shmat) |
| `NetmapPool`, `NetmapBuffer` | FreeBSD | Exclusive port registration and bounded extra packet-buffer pool; restores the kernel free list at teardown. Ring metadata remains private. [netmap(4)](https://man.freebsd.org/cgi/man.cgi?query=netmap&sektion=4) |
| `MemorySection`, `SectionMapping` | Windows | Pagefile-backed NT section, optionally large pages, with kernel-only mapping and T2 CPU access. [Large pages](https://learn.microsoft.com/en-us/windows/win32/memory/large-page-support) |
| `AwePages`, `AweMapping` | Windows | Nonpageable physical memory and exclusive mapped state, with explicit remapping. [AWE](https://learn.microsoft.com/en-us/windows/win32/memory/address-windowing-extensions) |
| `DeviceMemoryHandle` | Windows | Owned device-exported NT handle, such as a D3D12 shared resource, with a T2 extent obligation. [D3D12 sharing](https://learn.microsoft.com/en-us/windows/win32/api/d3d12/nf-d3d12-id3d12device-createsharedhandle) |
| `IoSurface`, `MachMemoryEntry` | macOS | Framework allocation and named Mach memory object. Send rights convey ownership independently of Unix descriptors. Mapped CPU access is T2. |
| `MetalBuffer`, `MetalNoCopy` | macOS | Retained Metal object or owned page-aligned no-copy allocation. Shared storage supports kernel-address mapping and T2 CPU access. [MTLBuffer](https://developer.apple.com/documentation/metal/mtlbuffer) |
| `DeviceMemory<T>`, `ExternalHostMemory<T>` | All | T2 adoption of an external allocation owner or host pointer with a tracked initialized prefix, including imported Vulkan memory. |

`PageSize::Base` is the running kernel's page, read at runtime because one
ARM64 Linux binary can meet 4, 16 or 64 KiB pages. A slab's mapping is
rounded up to whole pages of that size.

Slabs request `PageSize::Huge` (2 MiB) or `Giant` (1 GiB) explicitly when
the platform supports that size. Linux uses hugetlb, FreeBSD uses large-page
shared objects, Intel macOS uses the XNU 2 MiB superpage flag, and Windows
uses large-page or `VirtualAlloc2` nonpaged options. A request fails when
its page size is unavailable. `Slab::new_transparent_huge` requests Linux
THP but retains `Base` page size. FreeBSD large-page slabs are not
inherited by a forked child. NUMA slabs bind future allocation on Linux
and prefer a node on Windows; Linux populates node-bound `Huge` and
`Giant` slabs at creation, so a node shortage fails there. The backing's `numa_node()` reports the
requested node. `contiguous()` reports a guaranteed physically contiguous
extent, which can be a single large page or a CMA allocation.

`KernelSource::pin_policy` is propagated into buffer sets, request slices
and backend lowering. `NoPin` refuses direct I/O, zero-copy send and
registered-buffer routes. Device IOVAs are properties of a particular IOAS
registration. They do not establish physical contiguity. Arbitrary
physically contiguous allocation and PCI P2PDMA allocation remain
kernel-side facilities. A driver may export the resulting memory as DMA-BUF.

io_uring, IoRing and RIO fixed-buffer registration is engine-owned and
uses `Engine::register_slab`. Packet rings and hardware DMA operations
build on their corresponding registrations without granting unrelated
memory access. See [quirks](quirks.md) for admission and synchronization
obligations and [native verification](native-kernel-verification.md) for
fixture requirements.

## Handoff pool

Graph handoffs and two-step `Transfer` bounce copies use engine-owned
buffers from `HandoffPool` in [`engine.rs`](../src/engine.rs).

`Engine::scope` fallibly allocates `Config::handoff_buffers` buffers of
`Config::handoff_buffer_size` bytes each, 16 buffers of 16 KiB by default.
Each buffer is an uninitialized [`Heap`](../src/buf.rs) allocated with
`Heap::try_new`. The pool is last-in, first-out and never zeroes a buffer
again, so a buffer starts uninitialized and later holds bytes from earlier
leases.

A consumer sees only what its producer wrote:

- `graph_write_request` limits a consumer to the producer's recorded length,
  or to the length a linked read must produce.
- Only `ReadSeekable` producers pass a length ahead of completion.
  `chain_candidate` never links after `RecvSequential`, and a short io_uring
  read cancels the rest of its link chain.

`a_reused_handoff_buffer_never_shows_an_earlier_lease` in
[`handoffs.rs`](../tests/kernel/unix/engine/handoffs.rs) pins this on every
Linux primary with a one-buffer pool. It runs a full read, a short read
(consumers skipped, destinations empty) and, where sequential receives
exist, a 2-byte receive that writes only its 2 bytes. Sizing consumers by
capacity instead fails it.

## Measured

Release builds on Linux x86_64, io_uring, files on tmpfs, best or median of
repeated runs. Each figure held across three runs.

| Question | Result |
| --- | --- |
| Startup share saved by uninitialized storage (`Box::new_uninit_slice`) | 3.5% of `Engine::scope` at 16 × 16 KiB; 1.3% at 16 × 4 KiB; 20% at 16 × 64 KiB; 50–66% at 256 × 16–64 KiB. |
| Handoff graph (read, two writes) with every buffer pinned in io_uring's table | −2.7% to +2.9% per graph at 4, 16 and 64 KiB, within noise. A graph costs about 17 µs; a fixed buffer saves up to 0.7 µs on a single 64 KiB read and nothing measurable at 4 KiB. |

Uninitialized `Heap` storage (`NonNull<MaybeUninit<u8>>` + length) with `IoBuf`
initialized-prefix tracking (`0 <= len <= initialized <= capacity`) now backs
both caller buffers and `HandoffPool` directly without needing a separate
private buffer type. Larger startup savings at large pools still trade eager
zeroing for first-use page faults; callers who want eager zeroing use
`Heap::try_zeroed`, `IoBuf::try_heap_zeroed`, or `IoBuf::zero_init`. The pool
takes about 40% of default startup, far more than its 10 µs of zeroing; the
rest is not attributed.

Pinning is not used because it gains nothing measurable on handoffs, and it
would draw on the locked-memory limit and buffer table that
`Engine::register_slab` uses. Callers who want fixed-buffer transfers
register a [`Slab`](../src/slab.rs).

## Options not used

| Option | Reason |
| --- | --- |
| `core::io::BorrowedBuf` | Unstable (`core_io_borrowed_buf`, [#117693](https://github.com/rust-lang/rust/issues/117693)). |
| Engine-wide `Allocator` (stable since 1.100) | The `VecDeque` `*_in` constructors, `Vec::try_with_capacity_in`, `Box::try_new_in` and `Box::new_uninit_slice_in` are unstable (`allocator_ext`, [#163177](https://github.com/rust-lang/rust/issues/163177)), so it could not cover the engine's queues. Fallible startup needs only `try_reserve_exact`, which is stable. |
| [`allocator-api2`](https://docs.rs/allocator-api2/0.4.0/) 0.4.0 | A stable copy of a trait std now provides at the MSRV. |
| [`bumpalo`](https://docs.rs/bumpalo/3.20.4/bumpalo/) 3.20.4 | Operations retire one by one; an arena frees everything together. Its `allocator_api` feature needs nightly. |
| [`bytes`](https://docs.rs/bytes/1.12.2/bytes/) 1.12.2 | `freeze` and slicing share payloads without a copy, but a small retained slice keeps the whole buffer alive. Kernel ownership and recycling stay in the engine. |
| [`slab`](https://docs.rs/slab/0.4.12/slab/) 0.4.12 | [`slots.rs`](../src/slots.rs) already rejects stale generations and reserves bounded capacity. |
| [`tokio-uring`](https://docs.rs/tokio-uring/0.5.0/tokio_uring/buf/trait.IoBufMut.html) 0.5.0, [`compio-buf`](https://docs.rs/compio-buf/0.8.3/compio_buf/trait.IoBufMut.html) 0.8.3 buffer traits | Both track an initialized length apart from the capacity (`bytes_init`/`set_init`; `buf_len`/`buf_capacity`/`SetLen::set_len`). Charon's `IoBuf` tracks `0 <= len <= initialized <= capacity` natively while keeping in-flight ownership in the engine's typestate. |
