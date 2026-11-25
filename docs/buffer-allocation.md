# Buffer allocation plan

**Planned work.** This page plans how graph handoff buffers are allocated
and lists which allocation crates and Rust 1.100 APIs apply. Nothing on this
page has shipped. Crate-wide toolchain adoption is planned in
[toolchain adoption](toolchain-adoption.md).

## Current behaviour

`HandoffPool::new` in [`engine.rs`](../src/engine.rs) allocates
`Config::handoff_buffers` buffers of `Config::handoff_buffer_size` bytes
each when the engine starts. The default is 16 buffers of 16 KiB. Each buffer
is a [`Heap`](../src/buf.rs), and `Heap::new` zeroes it with
`vec![0; capacity]`. `take` and `give_back` reuse the buffers and never zero
them again. So zeroing costs one `alloc_zeroed` per buffer at startup and
nothing in steady state. For large sizes the allocator can hand out pages the
kernel has already zeroed, so the startup cost can be smaller still.

Because buffers are reused without clearing, a consumer must only see the
bytes its producer wrote. Two rules keep it that way:

- `graph_write_request` limits a consumer to the producer's recorded length,
  or to the length a linked read is expected to produce.
- Only `ReadSeekable` producers pass that expected length ahead of
  completion. `chain_candidate` never links after `RecvSequential`, and a
  short io_uring read cancels the rest of its link chain.

Tests in [`handoffs.rs`](../src/engine/unix_tests/handoffs.rs) cover short
receives and short reads. None of them reuses one buffer for two leases, so
none would catch an old lease's tail reaching a consumer.

## Options

| Option | Verdict | Reason |
| --- | --- | --- |
| `Box::<[u8]>::new_uninit_slice` (std) | Stage 3, only if the stage 2 gate passes | It saves only the one-time startup zeroing. It also needs a private type, because `Heap` allows safe `set_len` and full-capacity `as_mut_slice`, and both need initialized bytes. A length bug would then expose freed heap memory rather than the engine's own earlier data. |
| `core::io::BorrowedBuf` | Reject until stable | It is the std vocabulary for initialized-prefix tracking, but it is still unstable (`core_io_borrowed_buf`, [#117693](https://github.com/rust-lang/rust/issues/117693)). |
| `allocator_api` (Rust 1.100) | Defer | `Allocator`, `Vec::new_in`, `Vec::with_capacity_in` and `Box::new_in` are stable. The `VecDeque` `*_in` constructors, `Vec::try_with_capacity_in`, `Box::try_new_in` and `Box::new_uninit_slice_in` are still unstable (`allocator_ext`, [#163177](https://github.com/rust-lang/rust/issues/163177)). The engine sizes its `VecDeque` queues at startup, so an engine-wide accounting allocator cannot cover them yet. Fallible startup does not need it: `Vec::try_reserve_exact` and `VecDeque::try_reserve_exact` are already stable. |
| [`allocator-api2`](https://docs.rs/allocator-api2/0.4.0/) 0.4.0 | Reject | It is a stable copy of the trait that std now provides at the MSRV. |
| [`bumpalo`](https://docs.rs/bumpalo/3.20.4/bumpalo/) 3.20.4 | Reject | In-flight operations retire one by one, while an arena frees everything together. Its `allocator_api` feature still sets `#![feature(allocator_api)]` and so needs nightly. |
| [`bytes`](https://docs.rs/bytes/1.12.2/bytes/) 1.12.2 | Reject now | `freeze` and slicing share finished payloads without a copy, but a small retained slice keeps the whole buffer alive. Consider an optional adapter only when a consumer needs shared payloads. Kernel ownership and recycling stay in the engine. |
| [`slab`](https://docs.rs/slab/0.4.12/slab/) 0.4.12 | Reject | [`slots.rs`](../src/slots.rs) already rejects stale generations and reserves bounded capacity. [`slab.rs`](../src/slab.rs) serves aligned, registerable pages. |
| `compio-buf` 0.8.3, `tokio-uring` 0.5.0 buffer traits | Design reference only | They track an initialized length next to the capacity for completion I/O. Charon's sealed `IoBuf` already separates length from capacity and keeps ownership in the engine. Revisit them only when designing a public receive-buffer API. |
| Handoff pool carved from the registered page slab | Defer | Registered buffers save io_uring's per-operation page pinning, which repeats on every use, unlike zeroing. It waits on the `ReadFixed`/`WriteFixed` routes, which the [coverage matrix](coverage.md) lists as planned. |

## Stages

1. **Pin reuse on current code.** Add a handoff test with
   `with_handoff_buffers(1)`:
   - The first graph fills the buffer with a full 8-byte read.
   - The second graph's producer returns fewer bytes. Run it once as a
     `ReadSeekable` (its consumer is skipped) and once as a `RecvSequential`
     (its consumer writes only the new bytes).
   - Assert the destination bytes and length on each primary. On io_uring,
     also assert that `Engine::linked_chains` grew, so the test proves it ran
     the linked path. Use a destination that the copy and splice fusion
     planners do not rewrite.
2. **Measure startup.** In a release build, time `Engine::scope` startup and
   the first completed handoff with zeroed buffers against a
   `new_uninit_slice` prototype. Vary the buffer count (16, 256) and size
   (4 KiB, 16 KiB, 64 KiB). Use the same backend and allocator for both, and
   repeat until the spread is known. Continue only if the saving is
   reproducible and material next to total engine startup.
3. **Private uninitialized handoff storage**, only if stage 2 passes.
   - Give handoff buffers their own private type, never a `Heap`. It holds
     the capacity, the produced length and a stable raw pointer for the
     kernel.
   - Each lease starts with zero readable bytes. Consumers and bounce copies
     read only the produced prefix.
   - Prove the prefix bound with a Kani harness and a negative control. Run
     Rust-side accesses under Miri.
   - Rerun the stage 1 test on every applicable primary.
4. **Registered handoff buffers**, after the `ReadFixed` route ships. Carve
   the pool from the page slab, register it, and lower handoff reads and
   writes to `READ_FIXED`/`WRITE_FIXED`. Measure it against the stage 2
   baseline.

Each stage records the configurations it tested and replaces this page's
planned text with the shipped contract.
