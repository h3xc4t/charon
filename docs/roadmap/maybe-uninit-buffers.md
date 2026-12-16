# Uninitialized buffers, fallible allocation, and eager zeroing

Move `Heap` and `IoBuf` backing storage to `MaybeUninit<u8>`, track the
initialized prefix in the style of `bytes::BytesMut` / `tokio::io::ReadBuf`,
add fallible buffer allocation, and provide eager full-buffer zeroing.

## Initialization contract

- **Backing storage (`src/buf.rs`, `src/slab.rs`):** Store `Heap`'s allocation
  as `NonNull<[MaybeUninit<u8>]>` (keeping a raw pointer rather than `Box` so
  moves never invalidate in-flight kernel pointers). Relax `MemorySource` from
  requiring all `capacity` bytes to be initialized to guaranteeing that the
  first `initially_initialized()` bytes (at most `capacity`) are initialized
  while the remaining bytes are mapped `MaybeUninit<u8>`. Anonymous-mapped
  `SlabSlice` and zero-allocated `Heap` return `capacity`; uninitialized `Heap`
  returns `0`. `Cons` delegates to its active member.
- **Prefix tracking on `IoBuf<S, St>`:** Track both `len` (readable/meaningful
  bytes) and `initialized` (initialized high-water mark), preserving the
  invariant `0 <= len <= initialized <= capacity` across every state
  transition (`new`, `widen`, `narrow`, `submit`, `cancel`, `complete`,
  `complete_with_len`, `unread`, `reset`).
  - `as_slice` / `as_mut_slice` expose `0..len` (`&[u8]` / `&mut [u8]`).
  - `initialized_slice` / `initialized_mut` expose `0..initialized`.
  - `spare_capacity_mut` (and `capacity_mut` updated to `&mut [MaybeUninit<u8>]`)
    expose writable `MaybeUninit<u8>` memory without reading uninitialized
    bytes.
  - Safe `set_len` checks `len <= initialized`; safe filling (`fill_from`,
    `put_slice`, `zero_init`) writes bytes and advances `initialized`
    automatically; direct writes through `MaybeUninit<u8>` advance the
    initialized prefix via an `unsafe fn assume_init_to` / `advance_mut` with
    a documented safety contract.
- **Completion-based I/O directions:**
  - **Reads from a buffer** (`Write`, `WriteDirect`, `Writev`, `WritevDirect`,
    `Send`, `SendMsg`, `SendZeroCopy`, `SendMsgZeroCopy`, `TlsSend`, `MemCopy`
    source, `AeadEncrypt`/`AeadDecrypt`/`Hash` input) submit only `0..len`,
    which is always within `0..initialized`.
  - **Writes into a buffer** (`Read`, `ReadDirect`, `Readv`, `ReadvDirect`,
    `Recv`, `RecvMsg`, `RecvZeroCopy`, `TlsRecv`, `DeviceIoControl` output,
    `MemCopy` destination, crypto output) may target uninitialized bytes up to
    `capacity`. On terminal completion with `n` transferred bytes,
    `complete_with_len(n)` sets `len = n.min(capacity)` and
    `initialized = initialized.max(len)`. Failed or canceled inbound operations
    (`unread`) set `len = 0` without advancing `initialized`.
- **No `&mut [u8]` over uninitialized memory:** Audit every driver and
  in-process path so uninitialized receive/output buffers never form `&[u8]` or
  `&mut [u8]` before initialization. In particular, update CPU/crypto output
  slices in `src/cpu.rs` (AEAD/TLS destination buffers), failure zeroization in
  `src/engine.rs` (zeroize via raw volatile writes or only initialized bytes
  instead of `from_raw_parts_mut(ptr, cap)`), and any `rustix` read/recv calls
  to use `MaybeUninit<u8>` or raw pointers.

## Fallible buffer creation and eager zeroing

- **Fallible constructors (`Result<_, Error>`):**
  - Add `Heap::try_new(capacity)` (uninitialized via `alloc::alloc::alloc`) and
    `Heap::try_aligned(capacity, align)` (uninitialized), plus
    `Heap::try_zeroed(capacity)` and `Heap::try_aligned_zeroed(capacity, align)`
    (via `alloc_zeroed`). All validate layout/alignment (`ErrorKind::InvalidInput`)
    and map allocator null to `ErrorKind::OutOfMemory`. Zero-capacity
    allocations avoid calling the allocator and preserve alignment provenance.
  - Add matching fallible `IoBuf` constructors (`try_heap`, `try_heap_zeroed`,
    `try_heap_aligned`, `try_heap_aligned_zeroed`) and migrate internal
    allocations (`HandoffPool` in `src/engine.rs`, QUIC endpoint buffers in
    `src/quic/endpoint.rs`) away from panicking `Heap::new`.
  - Decide whether infallible `Heap::new` stays as a thin wrapper (or is
    replaced/deprecated) and align `Heap::aligned` with the zeroed vs
    uninitialized naming.
- **Eager full-buffer zero-initialization:**
  - Construction-time zeroing (`try_zeroed` / `try_aligned_zeroed`) starts with
    `initialized == capacity` without touching pages unnecessarily where the OS
    provides zero pages.
  - In-place `IoBuf::zero_init(&mut self)` (on `Unsubmitted`, `S: CpuWritable`)
    and `Heap::zero_init(&mut self)` write zeroes across `0..capacity` and
    advance `initialized` to `capacity` (leaving `len` unchanged; optionally
    provide `zero_fill` if callers also want `len = capacity`).

## Implementation and acceptance

- [ ] Update `Heap` to `NonNull<[MaybeUninit<u8>]>`, add fallible uninitialized
  and zeroed constructors, and implement `MemorySource::initially_initialized`
  for `Heap`, `SlabSlice`, `Cons`, and `Nil`.
- [ ] Add `initialized` tracking and `MaybeUninit` / eager-zeroing APIs to
  `IoBuf`; restrict safe `set_len` to `0..=initialized` and preserve
  `0 <= len <= initialized <= capacity` across all transitions.
- [ ] Audit and update `src/cpu.rs`, `src/engine.rs` (zeroization and
  `HandoffPool`), `src/quic/endpoint.rs`, and all `src/sys/` drivers so no path
  forms `&[u8]` or `&mut [u8]` over uninitialized memory.
- [ ] Add unit tests, Miri tests exercising uninitialized allocations through
  partial writes, completions, crypto/copy paths, and eager zeroing, and
  `compile_fail` doctests for state/capability enforcement.
- [ ] Prove `0 <= len <= initialized <= capacity` inductively across `IoBuf`
  transitions with Kani plus a negative control.
- [ ] Add native kernel tests reading/receiving into uninitialized `Heap`
  buffers (aligned and unaligned) and writing back the initialized prefix.

Update `docs/architecture.md` and `docs/verification.md` alongside the
implementation, and remove this plan when shipped.

[Architecture](../architecture.md) · [Verification](../verification.md) · [Memory routes](memory-routes.md)
