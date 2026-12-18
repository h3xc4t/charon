# Buffer backings

Planned. [`IoBuf`](../../src/buf.rs) is generic over its backing
through six promises:

```text
OpaqueSource --+-- KernelSource -- MemorySource -- CpuAccessible -- CpuWritable
               +-- HandleSource
```

This plan lists every backing charon could adopt, classifies each against
these promises, and orders the work. Backings owned by other plans are
linked, not repeated.

## Shipped

| Backing | Highest promise | Notes |
|---|---|---|
| `Heap` | `CpuWritable` | Fallible, optionally aligned and zeroed allocation |
| `SlabSlice` | `CpuWritable` | Base pages or 2 MiB hugetlb (`PageSize::Huge`); never falls back |
| `VmSlice<ReadWrite>` | `CpuWritable` | Committed reservation granules |
| `VmSlice<ReadOnly>` | `CpuAccessible` | Sealed `memfd` view (`Protection::ReadOnly`) |
| Wired file view (kqueue) and Windows placeholder view | `KernelSource` and up, by vouch | Mapped into reservations by `MemMap` |
| `Cons` buffer sets | Weakest member | Vectored operations |
| io_uring registered and provided buffers, RIO registered slabs | Internal | Engine-owned; not a caller backing |

`HandleSource` and `OpaqueSource` have no concrete implementor in the
crate. Callers implement them; descriptor messages carry a `HandleSource`
range.

## Classification rules

Three checks place each candidate:

1. **Address I/O.** A backing reaches `KernelSource` only if ordinary
   system calls may transfer through its address. Memory the kernel
   refuses to pin (for example `memfd_secret`, which `get_user_pages`
   refuses) can still serve copying calls. Mark it `NoPin`, so the engine
   never registers it with io_uring, IoRing or RIO, and never uses it for
   `O_DIRECT`.
2. **Sole writer.** `MemorySource` requires that nothing else writes the
   memory. A backing a device or another process may write concurrently,
   such as a mapped dma-buf, caps at `KernelSource`. It rises higher only
   through an `unsafe` vouch (T2) that names the synchronisation the
   caller performs.
3. **Expressible property.** The promises cannot express physical
   contiguity, IOVA placement or NUMA placement. Each is planned as a
   query method beside `KernelSource::page_size`, outside the safety
   contract. No such property becomes a new trait unless an operation
   needs it at the type level.

## Planned backings

Each row ships one implementor with tests for success, refusal,
exhaustion and teardown on its fixture. Rows that need only in-tree
modules run on the existing guests. Each row cites its primary source.

| Backing | OS | Highest promise | New surface | Fixture |
|---|---|---|---|---|
| Owned `memfd` range | Linux, FreeBSD 13.0+ | `HandleSource` | Implementor; seals via existing sealing code | Guest |
| [dma-heap](https://docs.kernel.org/userspace-api/dma-buf-heaps.html) buffer (`system`, CMA `default_cma_region`) | Linux | `HandleSource`; `KernelSource` when mapped | Implementor; CMA reports `contiguous()` | Guest with `/dev/dma_heap` |
| [udmabuf](https://github.com/torvalds/linux/blob/master/include/uapi/linux/udmabuf.h) export of a `memfd` | Linux | `HandleSource`; source view stays `MemorySource` until exported | Implementor; requires `F_SEAL_SHRINK`, refuses `F_SEAL_WRITE` ([udmabuf.c](https://github.com/torvalds/linux/blob/master/drivers/dma-buf/udmabuf.c)) | Guest with `udmabuf` module |
| Mapped dma-buf | Linux | `KernelSource`; `CpuAccessible` only by vouch | `DMA_BUF_IOCTL_SYNC` bracket around CPU access ([dma-buf](https://docs.kernel.org/driver-api/dma-buf.html)) | Guest (udmabuf or heap) |
| 1 GiB hugetlb (`MAP_HUGE_1GB`, [mmap(2)](https://man7.org/linux/man-pages/man2/mmap.2.html)) | Linux | `CpuWritable` | `PageSize::Giant`; `GranuleOrder::MAX` already 1 GiB | Guest with reserved 1 GiB pool |
| Transparent huge pages (`MADV_HUGEPAGE`) | Linux | `CpuWritable` | Advice only: huge pages [not guaranteed](https://docs.kernel.org/admin-guide/mm/transhuge.html), so `page_size()` stays `Base` | Guest |
| `memfd_secret` ([5.14](https://man7.org/linux/man-pages/man2/memfd_secret.2.html)) | Linux | `CpuWritable`, `NoPin` | Pin-refusal query; removed from the kernel direct map | Guest booted with `secretmem.enable=1` where needed |
| DAX `MAP_SYNC` file view | Linux | `KernelSource` | `MAP_SHARED_VALIDATE` view in a reservation | Guest with an emulated pmem device |
| NUMA-bound slab (`mbind`, `MemExtendedParameterNumaNode`) | Linux, Windows | `CpuWritable` | Slab option and `numa_node()` query | Multi-node guest |
| [Large pages](https://learn.microsoft.com/en-us/windows/win32/memory/large-page-support) (`MEM_LARGE_PAGES`, `SEC_LARGE_PAGES`) | Windows | `CpuWritable` | `PageSize::Huge` on Windows; needs `SeLockMemoryPrivilege`, non-pageable | Windows guest with the privilege |
| `VirtualAlloc2` `NONPAGED_LARGE` / `NONPAGED_HUGE` ([attribute flags](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-mem_extended_parameter)) | Windows | `CpuWritable` | Reservation option | Windows guest with the privilege |
| [AWE](https://learn.microsoft.com/en-us/windows/win32/memory/address-windowing-extensions) physical pages | Windows | `CpuWritable` while mapped | Remap is a `MemMap` transition; contiguity not promised | Windows guest with the privilege |
| IoRing registered buffers ([build 22000](https://learn.microsoft.com/en-us/windows/win32/api/ioringapi/nf-ioringapi-buildioringregisterbuffers)) | Windows | Internal | Engine-owned, like io_uring fixed buffers | Windows 11 guest |
| [`shm_create_largepage`](https://man.freebsd.org/cgi/man.cgi?query=shm_create_largepage&sektion=3) | FreeBSD | `HandleSource`; `CpuWritable` when mapped | Implementor; physically contiguous chunks | FreeBSD guest |
| ISM / DISM (`SHM_SHARE_MMU`, `SHM_PAGEABLE`, [shmat(2)](https://illumos.org/man/2/shmat)) | illumos | `CpuWritable` | Implementor with the illumos readiness backend | illumos guest |

## Evaluate

These have a user-space mechanism but need an external fixture or API
before they can be placed. Each records a decision (planned, refused or
absent) with its reason.

| Candidate | OS | Question |
|---|---|---|
| [iommufd](https://docs.kernel.org/userspace-api/iommufd.html) IOAS (`IOMMU_IOAS_MAP`, `IOMMU_IOAS_MAP_FILE`) | Linux | Is an IOVA-mapped buffer a backing, or an engine-owned registration like io_uring fixed buffers? Needs a VFIO device. |
| DRM PRIME and V4L2 `VIDIOC_EXPBUF` exports ([PRIME](https://docs.kernel.org/gpu/drm-mm.html#prime-buffer-sharing), [EXPBUF](https://docs.kernel.org/userspace-api/media/v4l/vidioc-expbuf.html)) | Linux | Arrive as dma-buf descriptors, so they reuse the dma-buf rows. Needs GPU or capture hardware for native tests. |
| Vulkan external memory (dma-buf, host pointer) and [D3D12 shared handles](https://learn.microsoft.com/en-us/windows/win32/api/d3d12/nf-d3d12-id3d12device-createsharedhandle) | Linux, Windows | `OpaqueSource` or `HandleSource` without a graphics dependency? Belongs with the language bindings if it needs one. |
| IOSurface, Mach memory entries, Metal no-copy buffers | macOS | Which reach `HandleSource` through a Mach port, and what CPU access requires. Needs primary-source review. |
| Superpages (`VM_FLAGS_SUPERPAGE_SIZE_2MB`, [vm_statistics.h](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/vm_statistics.h)) | macOS | Whether arm64 honours the flag; probe by attempt. |
| netmap shared rings ([netmap(4)](https://man.freebsd.org/cgi/man.cgi?query=netmap&sektion=4)) | FreeBSD | Engine-owned packet backend like AF_XDP rather than a caller backing. |

## Absent

| Mechanism | Reason |
|---|---|
| Arbitrary physically contiguous allocation | No portable user-space API. Only CMA heaps, hugetlb pages, Windows large pages and FreeBSD large-page objects give contiguity, per chunk. `contigmalloc(9)`, `bus_dma(9)` and `MmAllocateContiguousMemory` are kernel interfaces. |
| PCI P2PDMA memory | [Allocation is kernel-side only](https://docs.kernel.org/driver-api/pci/p2pdma.html); reaches user space only as a driver's dma-buf. |

## Owned by other plans

- io_uring zero-copy receive area and device-memory TCP:
  [#55](https://github.com/h3xc4t/charon/pull/55).
- AF_XDP UMEM: [#36](https://github.com/h3xc4t/charon/pull/36).
- RDMA memory regions: [#37](https://github.com/h3xc4t/charon/pull/37).
- Packet socket rings: [#82](https://github.com/h3xc4t/charon/pull/82).

Those plans consume backings from this one. For example, a dma-buf
backing feeds the zero-copy receive area and RDMA memory registration.

## Order

1. Owned `memfd` range, then dma-heap and udmabuf: the first concrete
   `HandleSource` implementors, testable on the Linux guest.
2. Mapped dma-buf with its sync bracket and T2 vouch.
3. Query methods: `contiguous()`, `numa_node()`, pin refusal.
4. Page sizes: 1 GiB hugetlb, Windows large pages, FreeBSD large-page
   objects.
5. `memfd_secret`, DAX, AWE, ISM/DISM.
6. Evaluate rows.

Update architecture, coverage, quirks and the `buf` module docs with each
backing. Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Coverage](../coverage.md) · [Quirks](../quirks.md)
