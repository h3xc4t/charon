# Handoff buffer allocation

Graph handoffs and two-step `Transfer` bounce copies use engine-owned
buffers from `HandoffPool` in [`engine.rs`](../src/engine.rs). This page
states how those buffers are allocated and reused, what was measured, and
why other allocation schemes are not used.

## Contract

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
