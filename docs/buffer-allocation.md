# Buffer allocation study

**Planned experiment.** Compare uninitialized boxed storage with the current
zeroed heap for engine-owned graph handoffs. A handoff has a fixed capacity,
one producing read and an engine-tracked lifetime. Its consumers can use the
prefix the producer filled. The performance benefit is unmeasured.

## Findings

- **Boxed slices.** In [`Heap::new`](../src/buf.rs), `vec![0; capacity]`
  initializes the bytes. Converting the vector to a boxed slice discards spare
  capacity. `Box::<[u8]>::new_uninit_slice(n)` allocates fixed storage as
  `[MaybeUninit<u8>]`. A short read initializes only its written prefix.
  Keep the allocation in its original element type through deallocation. The
  public `Heap` contract permits safe length increases and a mutable byte slice
  over the full capacity. Those APIs require every byte to be initialized.
  Direct I/O also needs the explicit alignment supported by `Heap::aligned`.
  [Box constructors](https://doc.rust-lang.org/std/boxed/struct.Box.html#method.new_uninit_slice)
  and [Vec conversion](https://doc.rust-lang.org/std/vec/struct.Vec.html#method.into_boxed_slice).
- **Bytes 1.12.2.** A `BytesMut` view tracks an initialized prefix and spare
  capacity. `split_off` can divide capacity into disjoint views before a write.
  Each view could then have its own Charon ownership state. Publishing written
  bytes with `set_len` requires evidence of initialization. Freezing and
  slicing can share completed payloads across protocol consumers without a
  payload copy. A small retained slice can keep the whole allocation alive.
  Consider an optional adapter when a consumer needs this sharing. Keep kernel
  ownership, release notifications and permission to recycle in the engine.
  [BytesMut](https://docs.rs/bytes/1.12.2/bytes/struct.BytesMut.html) and
  [Bytes](https://docs.rs/bytes/1.12.2/bytes/struct.Bytes.html).
- **Tokio slab 0.4.12.** Its growable collection reuses integer keys.
  Charon's [slots](../src/slots.rs) reject stale generations and reserve
  bounded capacity before submission. Its [page-backed slab](../src/slab.rs)
  serves aligned memory and registration. Neither use gains a simpler
  implementation from adopting the collection. [slab API](https://docs.rs/slab/0.4.12/slab/).
- **bumpalo 3.20.4.** Arena reset fits temporary planner values that all expire
  together. In-flight operations retire independently. Reset skips destructors
  for directly allocated values. Profile planner allocations before introducing
  an arena. [bumpalo allocation and destruction](https://docs.rs/bumpalo/3.20.4/bumpalo/).
- **Per-allocator collections.** On the Rust 1.100 MSRV, `Allocator`,
  `Vec::with_capacity_in` and `Box::new_in` support caller-selected
  allocation. Potential uses include accounting for engine-owned allocations
  and enforcing an engine budget through fallible paths. The global
  `Box::new_uninit_slice` is stable. Its custom-allocator and fallible
  counterparts still require `allocator_ext`. Bumpalo 3.20.4 gates its
  standard allocator implementation behind a nightly feature. Its stable
  `allocator-api2` feature implements that crate's separate trait.
  [Rust 1.100](https://blog.rust-lang.org/2026/11/12/Rust-1.100.0/) and
  [allocator extensions](https://github.com/rust-lang/rust/issues/163177).

## Experiment and acceptance

1. Measure the existing [handoff pool](../src/engine.rs) in a release build.
   Record engine startup, first completed handoff and steady-state reuse
   separately. Vary buffer size, pool size and the fraction of each buffer
   written. Use the same backend, workload and allocator for both runs.
2. Prototype a private boxed handoff allocation. Track capacity and produced
   length separately. Start each lease with zero readable bytes. Pass a stable
   raw destination to the kernel and limit every consumer to proven writes.
   Audit bounce transfers and linked io_uring writes in particular:
   `graph_write_request` accepts a length override before completion.
   A pre-submitted consumer needs a backend guarantee that a short producer
   cancels it. Otherwise submit the consumer after the producer completes.
3. Exercise full and short reads, EOF, cancellation, partial and uncertain
   outcomes, and two successive leases where the second receives fewer bytes.
   Check the destination bytes and length, including for linked and bounce
   paths. A short or canceled producer must never disclose the previous
   lease's tail. Release storage only after the kernel and every consumer
   finish. Check prefix bounds and reuse with Kani, Rust-side access with
   Miri, and kernel completion semantics on each applicable native backend.
4. Compare repeated measurements against the baseline, including first-use
   latency. Adopt the private path only with a reproducible workload benefit
   and passing safety checks. Record the tested configurations and observed
   trade-offs before considering a public receive-buffer API.
