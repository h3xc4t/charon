# Formal verification

Where charon uses formal verification, why the tool is Kani, and how to
write and run proofs. The ladder it sits on is in `AGENTS.md` §1; the
[architecture verification section](architecture.md#layers-and-verification) summarizes the checks.

## Test layout

The first directory under [`tests/`](../tests/) identifies how to run the code.
The next identifies its platform. Use `portable` for shared cases, `unix` or
`kqueue` for shared OS families, and the OS name for native-only cases.

| Directory | Contents | Entry point |
|---|---|---|
| `unit/` | In-process checks of Rust data and logic | `cargo test --lib` |
| `kernel/` | Tests that exercise real backend and OS behavior | `cargo test --lib` on the target OS |
| `integration/` | Public API checks compiled as separate Cargo test targets | `cargo test --test <target>` |
| `runtimes/` | Tasks of other executors that use an `EngineThread` and the types and traits on it, in a package of its own | `cargo test` in `tests/runtimes` |
| `process/` | Executables that change process-wide state such as resource limits or signal dispositions | `cargo test --test <target>` |
| `doctest/` | Rustdoc examples and compile-fail fixtures, grouped by outcome before platform | `cargo +nightly test --doc` |
| `kani/` | Proof harnesses | `cargo kani --lib` |
| `loom/` | Concurrency models | The loom command in [AGENTS.md](../AGENTS.md) |
| `support/` | Fixtures used by test modules | Compiled with the tests that use them |

Keep the gated module declaration with the code under test. A `#[path]`
attribute points to the test file and gives it normal child-module access
to private implementation details. Include doctest Markdown at its Rustdoc
item with `#[doc = include_str!(...)]` so the example renders there and runs
with the documented platform and error-code requirements.

## Executor readiness

Run `cargo test --lib --features futures,tokio,async-io -- task`
on Linux, macOS, FreeBSD and Windows. The portable fixture exercises each
applicable primary, slot reuse, remote wakes around registration, earlier
deadlines, dropped futures, pool completions and coexistence with a foreign
future. On Linux the fixture also checks io_uring wake replacement after a
registration is dropped. On Unix, run `cargo test --lib -- readiness_delivers_a_native_pipe_completion`
to verify native I/O wakes. On Windows, run `cargo test --lib -- readiness_registration` and
`cargo test --lib -- registration_is_forgotten` to check recovery of a staged
IOCP packet at release and scope teardown.

## Sparse memory

Run `cargo test --lib sparse` on Linux in both profiles. The native tests
cover file-block allocation and release, host and device visibility,
range refusal, cancellation, forgotten staging, failed and partial positional
I/O, injected `msync` and `mremap` failures, and release of still-owned
address space. The portable tests and Kani
harnesses cover stale completion cookies, atomic admission, partial and
uncertain effects, and exclusion of pending and poisoned ranges.

## What charon needs from it

Charon's soundness rests on three kinds of claim, and each needs a
different check:

| Claim | Example | Checked by |
|---|---|---|
| Type-level protocol | an in-flight buffer cannot be dropped by user code | typestates, `compile_fail` doctests |
| What the kernel does | io_uring reads a path only when it prepares the entry | tests against the real kernel (`target_may_be_closed_once_submitted`) |
| Arithmetic and bookkeeping in our own code | a stale cookie never names a slot's next occupant; every granule lies inside its slab's mapping | **proofs** (this file), backed by unit tests |

Formal verification can only reach the third kind: it reasons about
charon's source, not about the kernel. Within it, what pays off is a
property that has to hold for *every* input (every 64-bit cookie, every slot
order, every granule index), where tests can only sample. Kani proves the
RFCOMM channel and L2CAP PSM validators for every input, and on Linux the
vsock, Netlink, packet, CAN and TIPC `sockaddr_*` conversions and the
`SCM_RIGHTS` records. The Bluetooth, Hyper-V, IEEE 802.15.4, NetBSD CAN and
macOS control conversions and CAN frame decoding have bounded unit tests.
Per-family kernel behaviour stays with real-kernel tests.

What charon asks of a tool, in order:

1. It checks the Rust that ships, not a hand-written copy of it, so a proof
   cannot drift from the code.
2. A failed proof comes with a concrete counterexample, ideally as a
   runnable unit test, so it reads like a failing test.
3. It handles `unsafe` code, raw pointers, `Box`, `Vec` and `RefCell`, and
   the crates charon depends on (`bitbybit`, `arbitrary-int`).
4. Proofs live next to the code, run through `cargo`, and do not change the
   crate's dependencies, toolchain or lints.
5. Writing a proof costs about what writing a property test does.

## The candidates

Only Kani was installed and run on charon. The other rows come from each
tool's documentation as last read and were not tried here; check them
before relying on a detail.

| Tool | How it works | Checks the real code | Counterexamples | `unsafe`, std, deps | Cost per property | Verdict |
|---|---|---|---|---|---|---|
| **Kani** | Bounded model checking of the compiled MIR, through CBMC | Yes | Yes, as a generated unit test (concrete playback) | Yes: raw pointers, `Box`, `Vec`, `RefCell`; no FFI (including the C `strlen` that `CStr` calls) and no threads | A harness of a few lines, like a property test | **Chosen** |
| Verus | SMT-based proofs; code and specifications written inside `verus!` | Only code moved into `verus!` | Rarely; failures name the unproved assertion | Own pointer model; partial std; its own toolchain | High: ghost state, loop invariants | Too invasive for the gain |
| Creusot | Deductive; Pearlite contracts as attributes, discharged by Why3 solvers | Yes, safe Rust | No | Safe Rust only; partial std | High: contracts and loop invariants | Cannot reach the unsafe modules |
| Prusti | Deductive, on the Viper toolchain | Yes, safe Rust | Partial | Safe Rust; tied to a specific older nightly | High | Development has slowed |
| Lean 4 via Aeneas | Translates safe Rust into a pure Lean model; proofs written in Lean | A translation of it (Aeneas's front end is also named Charon) | No; interactive proof | Safe Rust only; no raw pointers; interior mutability and closures limited | Highest: every property is a manual proof | Strongest guarantees, but cannot reach `slab.rs`, `path.rs` or `sys/` |
| Lean 4, hand-written model | Model the design in Lean and prove its invariants | No: a separate model | `plausible` finds counterexamples for decidable properties | Not applicable | High, plus keeping the model in step | Reserved for unbounded design proofs (below) |
| hax | Translates safe Rust to F* or Rocq (other back ends in progress); built for cryptographic code | A translation | No | Safe, mostly loop-free Rust | High | Fits audited crypto crates, which charon does not write (AGENTS §12) |
| Rocq: RefinedRust, rocq-of-rust | Separation logic over Rust in Rocq | A translation | No | RefinedRust covers `unsafe` | Very high; research tools | Not practical here |
| TLA+, P, Alloy | Model checking of a hand-written design model | No | Yes, as traces | Not applicable | Medium, plus keeping the model in step | Candidate for the slot lifecycle protocol (below) |
| Dafny, F*, Isabelle | Separate verified languages | No | Varies | Not applicable | High | No route to Rust code |
| loom, Miri | Exhaustive thread schedules; an interpreter that detects undefined behaviour | Yes | Yes | Yes | Low | Already in use; not proofs, but complementary |

For AArch64 Miri, the ML-KEM round-trip fixture is isolated because `ml-kem`
0.3.8 selects mandatory NEON instructions that Miri cannot interpret. Keep
native AArch64 and x86_64 Miri coverage for that fixture; other crypto
vectors still execute under AArch64 Miri.

## The choice: Kani for code, Lean for models

**Kani** is the only candidate that meets all five requirements. It checks
the code that ships, including `unsafe` code; a failure prints the
violated assertion and, with `--concrete-playback`, a unit test that
reproduces it. Harnesses are gated by `#[cfg(kani)]` and use the existing
`check-cfg` entry in `Cargo.toml`. It is
developed at AWS and used in the effort to verify Rust's standard library.

Its limits decide where proofs go:

- **Bounded.** Loops are unrolled to a fixed depth, so a proof covers every
  input up to a size. Proofs that start from *any* valid state and apply
  one operation (induction, as in `slots.rs`) remove the bound on the
  number of operations.
- **Solver cost.** Symbolic 64-bit division and symbolic allocation sizes
  can exhaust the solver: a symbolic element size in `element_index`
  timed out after ten minutes; a five-step operation sequence on a table
  of symbolic capacity exhausted a 62 GB machine; even with the capacity
  fixed at one, four steps took seven minutes. Fix such sizes as
  constants per harness, prefer induction to sequences, and state the
  bound in the harness's comment.
- **No foreign functions.** `KernelPath` has no proof because
  `CString::from_raw` and `CStr::from_ptr` call the C `strlen`; Miri
  covers it instead. Proving it would need a stub for `strlen`.
- **No system calls and no threads.** The drivers, the pool and the
  kernel's behaviour stay with tests, Miri and loom.
- **No `quic` feature.** Kani 0.69.0 crashes while it compiles the crate with `quic`
  (`contracts.rs:1306`), so the proofs in `tests/kani/*/quic/` do not run. The
  proofs of `checksum`, `compression` and `crypto` run with
  `cargo kani --lib --features <name> --harness <name>::`.

**Lean 4** has two jobs Kani cannot do. The first is proving that an
opt-in route's input predicate (`AGENTS.md` §18) admits only safe inputs
when the inputs are unbounded; the proof is about a model, so a Kani
harness or test checks the shipped Rust predicate against the same
statement, and the Lean file names the function it models. No Lean file
exists yet, so the suite has no Lean command; the first one adds it.
The second is proving a property of the
design for unbounded state, such as the slot lifecycle with multishot
streams, zero-copy notifications and DAG edges (build order 8 and later). If a model is written then, it goes in `verification/lean/`,
names the code it models, and is updated in the same change as that code
and `docs/architecture.md`. TLA+ is the alternative if counterexample
traces matter more than unbounded proofs; the decision is taken when the
model is needed, not before. Aeneas is not used: it cannot translate the
unsafe modules, which are where proofs pay most.

## What is proven

The module column names the implementation under proof. Run
`cargo kani list` on the target to list selected harnesses.

| Module | Harness | Property |
|---|---|---|
| `buf.rs` | `iobuf_new_establishes_initialized_invariant` | Wrapping any source with arbitrary `usize` capacity and `initially_initialized` establishes `0 == len <= initialized <= capacity`, clamping `initialized` to `capacity` |
| | `iobuf_transitions_preserve_initialized_invariant` | From any valid `IoBuf` (`0 <= len <= initialized <= capacity`, unbounded `usize`), every length, initialisation, lifecycle (`submit`, `cancel`, `complete`, `complete_with_len`, `unsent`, `unread`, `reset`) and buffer-set (`widen`/`narrow`) transition preserves the invariant without overflow and never shrinks `initialized`. Negative control: omitting `initialized` advancement in `IoBuf::complete_with_len` |
| | `iobuf_cpu_writable_ops_preserve_initialized_invariant` | For `Heap` buffers up to 4 bytes (`try_heap` and `try_heap_zeroed`), `fill_from`, `put_slice`, `zero_init` and `zero_fill` stay within allocation bounds and preserve `0 <= len <= initialized <= capacity` |
| `cookie.rs` | `user_cookies_round_trip` | Every kind, slot and generation comes back unchanged |
| | `user_cookies_are_injective` | Equal cookies mean equal kind, slot and generation |
| | `internal_cookies_are_disjoint` | No internal cookie equals a user cookie |
| | `any_bits_decode_safely` | Any 64 bits decode to a kind exactly when the low byte is a valid discriminant |
| `num.rs` | `usize_from_is_lossless`, `u64_from_usize_is_lossless`, `split_u64_recombines` | The casts and splits lose nothing |
| | `page_span_covers_the_buffer_in_whole_pages` | For every address, length, power-of-two page up to 2 MiB and rounding choice, an accepted `MemAdvise` range starts on a page, spans whole pages, holds the buffer, reaches past it only within its first and last page, and equals it without rounding. Negative control: dropping the rounding check |
| `direct.rs` | `direct_alignment_enforces_mem_offset_and_len` | For every power-of-two `mem_align`, `offset_align`, `len_align` (`1..=65536`), optional `max_io_bytes`, symbolic strict-provenance address `addr: usize`, `len: usize`, and `offset: u64`, `DirectAlign::check_single` admits iff all mathematical `%` alignment checks and `max_io_bytes` hold (returning `InvalidInput` otherwise), and non-zero/non-power-of-two inputs are rejected. Negative control: omitting `check_offset` in `DirectAlign::check_single` |
| `cpu.rs` | `halves_cover_exactly` | For every `u32` length, the two halves a `CpuBound` copy splits into add up to it exactly and differ by at most one byte, so the split covers the copy and ends |
| | `round_up_to_millis_never_fires_early` | Never shorter, less than 1 ms longer, whole milliseconds unless saturated at `Duration::MAX` |
| | `element_index_is_exact_for_*`, `element_index_rejects_zero_sizes` | `Some(i)` exactly for the address of element `i`, for element sizes 3, 32 (`OVERLAPPED`) and 4096 |
| `slots.rs` | `new_tables_are_valid` | A new table is empty, its free list complete |
| | `insert_takes_only_vacant_slots` | From any valid table: an insert takes a vacant slot under the key it announced, never a reserved one, and is refused only when every vacant slot is reserved. Negative control: `vacant` ignoring the reserve |
| | `reserves_fit_the_vacant_slots` | From any valid table: a reserve holds exactly what was asked when that many slots are available and changes nothing otherwise; a release gives back what it names; the reserve never exceeds the vacant slots. Negative control: `reserve` not checking `available` |
| | `remove_hits_only_the_live_key` | From any valid table: a removal hits exactly the live key, which misses afterwards |
| | `a_removed_key_never_names_the_next_occupant` | Including when the generation wraps from 65 535 to 0 |
| | `update_changes_only_the_live_value` | From any valid table: an update changes only the live key's value |
| | `next_keys_predict_inserts` | The predicted keys are the keys inserts get, and none is announced past the reserve. Negative control: `next_keys` ignoring the reserve |
| | `by_slot_answers_only_its_cookie` | Driver state answers only to the exact cookie stored |
| `path.rs` | `metadata_buffers_hold_what_was_written` | A `MetadataBuf` written through its raw address reads back what was written; every access is in bounds and aligned, and the allocation is freed once (Linux) |
| `path.rs` | `addresses_are_kept_in_order_and_all_counted` | For up to `CAPACITY + 1` addresses, `Addrs::collect` counts every one and keeps the first `CAPACITY` in order, so an `AddrBuf` reports truncation; a worker's write reads back through the buffer |
| `sys/uring.rs` | `capacity_leaves_room_for_every_entry` | For every completion queue size, the in-flight cap is at least one and leaves three entries per operation plus two for the wakeup poll |
| | `fixed_lookup_names_a_slab_holding_the_whole_transfer` | For up to two pinned slabs and any `(start, len)`, `first_holding` names the first slab holding every byte of the transfer, refuses one that crosses a slab edge or wraps the address space, and a nonempty transfer it names overlaps that slab (`overlaps_any`), so deregistration sees it |
| `sys/mod.rs` | `scatter_extend_accepts_only_whole_pages_within_the_limit` | For every page size that is a power of two up to 64 KiB (every one the targets use; the bound keeps division by a symbolic page tractable) and any address, length and starting page count, `scatter_extend` accepts exactly the members that are whole pages at a page boundary and keep a Windows scatter/gather list within `MAX_SCATTER_PAGES`, adding exactly their pages; `fill_scatter_segments` builds lists and graph fusion merges members by it, so a fused direct vectored node is never refused where its members would run. Negative control: admitting `MAX_SCATTER_PAGES + 1` |
| `sys/signal.rs` | `numbers_round_trip` | For any real-time range above the standard signals, and for an empty one, every signal the range numbers decodes back to itself, so a taken signal is never dropped as unknown |
| `sys/fcntl.rs` | `admitted_calls_fit_the_table` | For every system, command, argument and vetting, `admit` accepts exactly a command in the table that its guard permits, with an argument of the entry's direction and at least its length, reporting the entry's `may_block`; a command outside the table only when vouched for (`charon::hazmat`), as able to wait, else `Unsupported`; anything else `InvalidInput`. Negative controls: dropping the `arg_satisfies_shape` check in `admit`; admitting a vouched unknown command as unable to wait |
| `sys/maps.rs` | `intact_means_every_address_is_ours` | Whatever mappings `Cover` is fed, in any order, it says intact only if every address of the range lies in a mapping that was the reservation's own, so a failed map is never taken for one that left the granules reserved |
| `sys/console.rs` | `each_opt_in_is_required_exactly_for_its_signals` | A Windows signal wait needs `Quirks::CONSOLE_END_NOTIFY_ONLY` exactly when its set holds `Hangup` or `Terminate`, `CONSOLE_INTERRUPT_MAY_NEVER_COME` exactly when it holds `Interrupt`, and no other flag (the predicate checked at submit, §18) |
| | `events_stand_for_exactly_the_console_signals` | The bits of the process-wide blocked set round-trip, and a set keeps exactly its console signals through them |
| | `take_removes_exactly_what_it_returns` | Taking a pending console signal returns one of both sets and removes only it; a miss changes nothing |
| `slab.rs` | `granules_are_powers_of_two` | Granule sizes are non-zero powers of two |
| | `granules_fit_the_mapping` | For every page size that is a power of two from 4 KiB to 1 GiB, the mapping is whole pages, every granule `take` can hand out lies inside it, and no two overlap |
| `vm.rs` | `spans_are_exactly_the_ranges_inside` | For any granule order, reservation size and range, `span` returns the range's offset and length exactly when the range lies inside the reservation (and the reservation's length fits a `usize`), and what it returns ends inside it |
| | `granules_change_only_as_allowed` | For every change, granule state and ending: a change starts only from its own state and is `Busy` exactly on a changing or taken granule, nothing starts on a poisoned one, no ending leaves a granule changing or taken, and an undone change leaves it where it starts again, a done one where its inverse starts; only an uncertain replacement poisons, and a file's mapping comes only from a map (or an unmap undone) |
| | `granules_are_backed_only_as_their_access_allows` | For every access rule (`Backs`), caller's word (`Assurance`), starting granule, change and ending: a change `admits`, starting where `refusal` lets it, leaves a granule backed only as the rule allows, so anonymous memory never lies in a sealed file's reservation, and a file comes to lie in an anonymous one only by a map on the caller's word (`vm::Vouch`, T2) or an unmap that left a file already there; by induction, every file in an anonymous reservation was mapped on a word. Negative control: `admits` ignoring the word |
| | `releases_exactly_the_unpoisoned_runs` | For every table of up to four granules: a dropped reservation releases nothing while one is changing or taken, and otherwise releases ordered, disjoint, maximal runs that cover exactly the granules that are not poisoned |
| `vm.rs` | `uncertain_fixed_decommit_cannot_release_or_reuse_granules` | An uncertain fixed decommit refuses every future change, and teardown skips the granule. Negative control: treating the granule as reserved. |
| `vm/sparse.rs` | `sparse_reads_require_current_initialized_bytes` | Host reads require a host-visible mapping and current initialized bytes. Device reads require data visible to both sides. |
| | `sparse_range_admission_and_completion_are_atomic` | For two granules and every initial stable state and operation, admission preserves the table on refusal. A stale terminal event leaves it intact. A matching event commits both granules, restores both, or poisons both. |
| | `sparse_pending_and_poisoned_granules_refuse_every_operation` | A pending granule refuses every operation as `Busy`, and a poisoned one as `InvalidInput`, whatever its states and owner. Negative control: admitting on a pending granule. |
| | `sparse_disjoint_spans_settle_independently` | A stale cookie cannot settle its neighbour, and terminal settlement of one span preserves disjoint pending and stable granules. Negative control: poisoning a neighbouring granule during settlement. |
| `graph.rs` | `rewrite_preserves_caller_observed_outputs` | For every graph of up to three nodes and four edges (any node kind, `Syscall` included, any port and edge kind with `src < dst`) and any capabilities: a node whose buffer the caller observes is never fused into one that drops it (only `FusedCpuTransform` and kTLS-RX `RecvSequential` keep a buffer output) |
| | `fused_outcomes_map_one_to_one` | Every original node maps to one planned node, every planned node comes from one or two original nodes, and outcomes resolve back one to one |
| | `vectored_outcomes_conserve_bytes_and_bounds` | For merged vectored chains up to `MAX_IOV` segments, per-member outcomes conserve transferred bytes without overflow or negative/out-of-bounds splits |
| | `plan_preserves_topological_order` | Every planned edge satisfies `src < dst`; no stream-order dependency is reversed or dropped |
| | `encryption_is_dropped_only_on_a_ktls_descriptor` | An `AeadEncrypt` is fused into a send only if every sequential input of that send comes from a kTLS TX (`Tx` or `TxRx`) descriptor, and it has one |
| | `decryption_is_dropped_only_on_a_ktls_rx_descriptor` | An `AeadDecrypt` is fused into a receive only if every sequential input of that receive comes from a kTLS RX (`Rx` or `TxRx`) descriptor, and it has one. Negative control: accepting `KernelTls::Tx` in `RequiredCap::KtlsRxSource` |
| | `splice_fusion_requires_eligible_endpoints` | Every fusion into `NodeOp::Splice` requires `caps.has_splice`, at least one pipe endpoint (`pipe_nodes`), and splice-eligible peers on both endpoints (`splice_peers`). Negative control: dropping the `pipe_nodes` check in `SpliceMask::allows` |
| `checksum.rs` | `checksum_width_matches_algorithm` | For all five `ChecksumAlgorithm` variants and arbitrary seeds/32-bit or 64-bit values, `as_u32()` returns `Some` iff `bit_width() == 32`. Negative control: asserting 32-bit CRC-32 width is `64` |
| `compression.rs` | `compression_config_level_bounds_are_exact` | For every `CompressionAlgorithm` and `u8` level, `with_level` accepts iff `min <= level <= max`, and `default_level()` always validates cleanly |
| | `decompression_config_caps_never_overflow_and_validate_bounds` | For arbitrary `max_output_len`, `max_window_log`, `max_expansion_ratio`, and `input_len`, validated configs enforce `1..=COMPRESSION_HARD_MAX_OUTPUT_LEN` and `10..=24` window bounds and compute saturating `ratio_cap` without overflow. Negative control: accepting `max_output_len == 0` |
| `crypto.rs` | `tls13_sequence_never_wraps_or_exceeds_limit` | For every `(next_seq, records_used, record_limit)` in `u64`, `tls13_next_sequence` admits iff `records_used < record_limit` and `next_seq < u64::MAX`, advancing both by one without overflow and reporting `LimitReached` otherwise. Negative control: allowing `next_seq == u64::MAX` |
| | `tls13_nonce_is_injective_per_sequence` | For any 12-byte static IV and two distinct 64-bit sequence numbers, RFC 8446 §5.3 XOR nonces are distinct. Negative control: truncating the sequence XOR to 32 bits |
| | `tls13_header_round_trips_within_limits` | For any plaintext length up to `TLS_MAX_PLAINTEXT_LEN + 64`, `tls13_record_header` and `tls13_parse_header` accept iff `len <= TLS_MAX_PLAINTEXT_LEN` and round-trip the exact body length (`len + 17`). Negative control: admitting `TLS_MAX_PLAINTEXT_LEN + 1` |
| | `tls13_strip_inner_plaintext_accepts_only_valid_content_type` | For any bounded inner plaintext buffer up to 16 bytes, `tls13_strip_inner_plaintext` strips trailing zeroes, rejects all-zero or unknown content types with `InvalidData`, and accepts only valid `TlsContentType` bytes. Negative control: accepting byte `0` as valid |
| | `aead_nonce_len_is_exact` | `AeadNonce::from_slice` accepts strictly 12-byte or 24-byte nonces and rejects all other lengths with `InvalidInput`. Negative control: asserting a 12-byte nonce has length `24` |
| | `hash_validate_digest_bounds_xof` | `HashAlgorithm::validate_digest` accepts fixed digests and XOF lengths in `1..=64`, rejecting `0` or `> 64` |
| | `hpke_wire_overhead_is_exact` | For all five `HpkeSuite` variants, `wire_overhead() == encapped_len() + tag_len()` without overflow |
| `sys/unix/tls.rs` | `tls_rx_control_decoder_validates_bounds_and_discriminant` | For arbitrary control-message lengths and payload bytes on Linux (`TLS_GET_RECORD_TYPE`) and FreeBSD (`struct tls_get_record`), `decode_rx_control` validates exact payload bounds and `TlsContentType` discriminant without out-of-bounds reads or invalid enum values. Negative control: accepting truncated payload length |
| `sys/secondary.rs` | `secondary_registry_rejects_duplicates_and_stale_generations` | `ActiveRegistry` enforces bounded capacity (`Busy` without mutation), rejects duplicate admissions, delivers each cookie at most once, and rejects stale generations after slot reuse. Negative control: dropping generation match on completion |
| `sys/secondary.rs` | `drain_gate_transitions_preserve_wakeup_invariant` | Every `DrainGate` transition sequence rings the notifier iff moving `Armed -> Notified`, a notify in `Idle` changes nothing, `arm` moves only `Idle -> Armed`, and `finish_drain` never sleeps while `DrainingDirty` is set. Negative control: allowing `finish_drain` to transition `DrainingDirty -> Armed` |
| `stream.rs` | `pbuf_book_never_double_leases_or_overwrites` | For a 4-buffer `PbufBook` across any initial wrapping `u16` `ring_tail` and any sequence of `acquire`, `acquire_next`, and `release_slot` calls, buffers are never double-leased, slots never overwrite kernel-owned entries, and `ring_tail` wraps mod `u16` matching free-queue counts |
| | `stream_cq_headroom_preserves_single_shot_budget` | For every `(single_shot, reserve, cq_entries)` triple in `u32`, `stream_cq_headroom` matches exact `u64` `single_shot * 3 + reserve + 2 <= cq_entries` without overflow and agrees with `max_single_shot_with_reserve` |
| `bounce.rs` | `sequential_loss_is_never_no_effect` | For a `Sequential` source once Step 1 read bytes within `buf_cap`, `step` and `write_refused` never downgrade to `NoEffect` or silently emit a short `Completed`; every `PartialLoss` preserves `transferred + lost == read` and re-queued `StartWrite` strictly increases `written`. Negative control: returning `CancelEffect::NoEffect` on sequential reading cancel |
| | `seekable_source_never_reports_loss` | For a `Seekable` source, neither `step` nor `write_refused` emits `PartialLoss`, Step 2 finishes in one attempt, and reported transferred bytes never exceed `read`. Negative control: returning `PartialLoss` in `write_refused` for `Seekable` |
| `graph/steps.rs` | `begin_is_valid` | For every graph of up to four nodes, starting the roots yields a valid state |
| | `link_chain_keeps_every_rule` | Accepting a kernel-linked linear chain keeps `valid()`, checks a running head, unique single-predecessor pending tail edges in order, and never modifies `ended` or `succeeded` (leaving state unchanged on rejection). Negative control: omitting `pred != bit(cursor)` in `Progress::link_chain` |
| | `finish_keeps_every_rule` | From any valid state, a running node's end keeps the state valid, starts and ends only pending nodes, each node once, and starts a node only after its predecessors succeeded; a failure ends every pending descendant; an event for a node that is not running changes nothing. Covers a cancelled node that succeeds anyway |
| | `cancel_keeps_every_rule` | The same for a cancellation; a pending node ends with its descendants, a running one ends its descendants only, an ended one changes nothing. In both, the nodes ended are exactly the pending descendants: none is left pending, and none is ended that does not descend |
| | `nothing_is_stranded` | A valid state with nothing running has every node ended, so with the two above each node ends exactly once. Negative controls: ending only direct successors (fails `finish` and `cancel`), starting on any one succeeded predecessor (fails `finish`), a running node's cancellation ending nothing (fails `cancel`), ending every pending node (fails `finish` and `cancel`) |
| | `handoff_buffer_released_only_when_no_holder_can_run` | Whenever a buffer's holders (`producer \| consumers`) have all ended (`holders & !progress.ended() == 0`), none is running or pending and no later `finish` or `cancel` can start any holder, and `progress.is_done(len)` implies every buffer's holders have ended. Negative control: releasing when only the producer ended, ignoring consumer holders |
| | `handoff_plan_has_one_producer_and_a_user_for_each_end` | `plan_handoff` over every role and planned index of four nodes: a plan needs exactly one producer and a user for each descriptor it makes, each with an index below `MAX_NODES`, and returns exactly those users; no roles give no plan; every other mix is refused |
| `graph/repeat.rs` | `begin_is_valid` | For any cap and up to two targets, a repeater of three lanes starts valid, its first lane waiting. Negative control: not arming the first lane |
| | `received_keeps_every_rule`, `waiter_ended_keeps_every_rule`, `target_done_keeps_every_rule`, `item_ended_keeps_every_rule`, `cancel_keeps_every_rule`, `take_event_keeps_every_rule` | From any valid state of three lanes and two targets, each transition keeps the state valid (lanes above the cap idle, at most one waiting, distinct item numbers, the order gate, the phase rules); reports the terminal event exactly when the repeater ends; arms only an idle lane; cancels only instances in flight, and every one of them when the repeater stops; and releases every running lane whose gate opened. A failed item, or a failed stream, while claiming or draining stops the repeater as failed; a closed stream drains it. Stale events change nothing. Negative controls: not advancing `next_seq` (`received`), a closed stream leaving the repeater claiming and a failed one draining it (`waiter_ended`), no release (`target_done`, `item_ended`), a failed item not stopping (`item_ended`), the waiter left out of a stop's cancels (`cancel`), not arming after an event (`take_event`) |
| | `sends_follow_receive_order` | A sink is allowed to send to a target only when no older running item still holds it: every older item's sinks to that target ended (succeeded, failed or skipped). Negative control: the gate ignoring older items |
| | `the_oldest_holder_may_send` | The oldest running item that holds a target is always allowed to send to it, so the gate never holds every item back. Negative control: the gate counting the item itself as older |
| | `nothing_is_stranded` | A valid repeater that has not ended has a lane waiting, running or reporting. Negative control: dropping "stopped means some lane is not idle" from `valid` |
| | `ended_is_final` | Once ended, no transition changes the state or reports anything. Negative control: `cancel` accepted after the end |
| | `need_is_exact_and_refuses_only_what_cannot_run` | For any lane count, template size and stream buffer count, admission holds exactly lanes × nodes slots and one graph record per lane, and refuses (`InvalidInput`) just a lane count of zero, above `MAX_REPEAT_IN_FLIGHT` or above the stream buffers. Negative control: dropping the stream-buffer bound |

The `slots.rs` proofs explore every valid table of three slots (any
generations, any values, any free-list order) and every key, one index
past the table included, with any reserve up to the vacant slots. A new
table satisfies the free-list invariant (which includes the reserve
fitting within the free list), and `insert`, `remove`, `update`,
`reserve` and `release` each preserve it (`get`, `get_mut`,
`next_keys` and `iter` do not change the table's structure), so by
induction it holds after any sequence of those operations. `leak` breaks
it on purpose: it empties every slot without freeing it, and is called
only when the engine is abandoned.

Every harness has a negative control: the code it covers was broken on
purpose, the harness failed, and the code was restored. For example, a
cookie that drops the top generation bit, a removal that does not bump
the generation or free the slot, an update that frees a live slot, a
`next_keys` without the reversal, an io_uring cap of half the queue
instead of a third, an `element_index` that accepts the
index one past the end, a mapping one granule short, a reservation range allowed one granule
past the end, and a metadata read
one element past the buffer (reported as a dereference outside the
allocation).

`a_sent_rights_record_reads_back` in `sys::unix::rights::linux` covers every
list of up to `MAX_HANDLES` descriptors that `SendHandles` encodes: one
`SCM_RIGHTS` record that reads back whole, in order, at the length reported.
`rights_records_never_exceed_the_list` covers any control bytes a receive
reports: the walk ends and its records carry no more descriptors than a
`HandleList` takes. Negative controls: a length check one word too wide, and
records that advance by their header alone.

`sys::unix::name_proofs` covers the Linux socket names. Every vsock, Netlink,
packet, CAN (raw, ISO-TP, J1939) and TIPC socket address that charon encodes
decodes to itself, and `a_name_of_any_bytes_is_decoded_or_refused` covers up
to 28 arbitrary bytes of every family except Unix. Negative controls: swapped
fields, a protocol in host order, a lost extended-identifier flag and an
unchecked CAN length.

`control_record_progress_and_bounds` covers UDP ancillary records in
`sys::unix::message`. An accepted record fits the reported control
bytes and advances by its aligned length, even if the final record lacks
padding.

`send_record_bounds` covers the send-record builder in
`sys::unix::message`. A record pushed at an aligned offset ends at an
aligned offset inside the buffer, its padding is shorter than one
alignment step, and its length field covers its header and data; a
record that does not fit is refused. Its negative control drops the
rounding to the alignment.

`datagrams_partition_the_received_bytes` covers `net::Datagrams`. For
received lengths up to 8 bytes and every segment size, the ranges start
at zero, are contiguous and end at the received length. Each coalesced
range has the segment size, except a shorter, nonempty last one. A single
datagram is exactly one range, including an empty one. Its negative
control drops the clamp to the segment size.

`segment_round_trips_every_accepted_fragment`,
`segment_decode_accepts_only_canonical_in_range_segments` and
`replay_window_rejects_marked_ids_forever` cover `quic::records` with the
`quic` feature. For every ID, offset, record length and payloads up to
4 bytes, an accepted segment decodes to its fields, and a decoded segment
fits its record and re-encodes to the same bytes. For every reachable
replay window, a marked ID and every ID rejected before stay rejected.
The negative controls ignore one reserved byte, encode the record length
as the offset and omit the highest ID from the shifted window.

`truncated_ids_widen_to_the_senders_id` covers the ten-bit record IDs of
[CAN fragments](quic.md#can-fragments) and [radio links](quic.md#ieee-802154). For every window and record ID, a
widened ID keeps its low bits. It is the sender's ID whenever that lies in
the 1024 IDs from the oldest one the window tracks. The negative control
starts at the highest ID instead.

`accepted_frames_belong_to_the_link` covers `quic::ethernet` for every link and
every frame of up to 66 bytes, with the VLAN tag in the frame or taken off by the
kernel. An accepted frame has the link's addresses, VLAN and protocol, its packet
is the range its length names, and bytes follow it only where padding explains
them. The negative control assumes that no frame has padding.

`a_zero_byte_ends_any_damage` covers `quic::line` for every decoder state and every
byte. No byte overruns the packet, only a zero ends one, and after a zero the decoder
is ready for a fresh frame. The negative control allows any other byte instead.

`placed_frames_stay_inside_their_block` and `the_walk_never_turns_back` cover
`net::packet_ring` on Linux for every header a block can hold. A frame lies inside
its block and after its header, and the walk always moves on. The negative control
assumes that a block that holds a header also holds its frame.

`received_bytes_stay_inside_one_frame` covers `net::xdp` on Linux for every receive
descriptor and any number of frames. The bytes lie inside one frame of the memory. The negative control assumes that lying inside the memory is enough.

The loom models in `shared_queue::model` cover `quic::SharedQueue` with one-word
packets and one or two slots, over every interleaving of up to three preemptions. Each
packet arrives once, whole and in order, and no end sleeps through a wakeup or the
peer's close. The negative control rings no doorbell and deadlocks.

The loom models in `crew::model` cover the pool's count of workers and tasks: two tasks
and one elastic worker over every interleaving, and three tasks and two workers over up
to three preemptions. A worker that leaves while a submit arrives strands no task. The
negative control leaves without looking and strands one. The models replace the job queue
with a lock.

`accepted_messages_are_canonical` covers `quic::netlink` on Linux with packets
of up to 8 bytes: an accepted datagram is one message that re-encodes to the
same bytes, with nothing after its zero padding. The negative control assumes
that no message has padding.

`accepted_headers_are_canonical` covers `quic::MachPorts` on macOS. For every
message ID and size, an accepted pair is the one a packet of the decoded length
gets, and the packet lies inside the message. The negative control assumes that
no message has padding.

`accepted_fragments_are_canonical_and_in_range` and
`padding_picks_the_next_controller_length` cover `quic::can` on Linux with
`quic`. For every classical or FD payload of up to 8 bytes, an accepted
fragment lies in its record and encodes to the same header. For every used
length, the padded length is the smallest one a controller can send. The
negative controls skip the version and padding checks and pad 25 to 32
bytes to 48.

`message_chunks_fit_and_leave_room_for_continuation` covers
[`quic::Local`](quic.md#local-sockets-and-pipes) with the `quic` feature.
For every buffered length and incoming count, the checked sum must fit
the packet slot. A continued message needs at least one free byte.
The negative control accepts a continuation that fills the slot.

`ipv6_admits_only_complete_pinned_packets` covers the
[raw IP decoder](quic.md#ip-carriers) with `quic`. It varies both IPv6
addresses, the first byte, next header, reported length and available
bytes through one byte beyond the carrier limit. The negative control
removes the protocol check.

On Linux run `cargo test --features quic --lib -- --ignored carrier_over_sctp
sctp_partial_and_wrong_stream_retire_path raw_ip_privilege_denied` as a user
without `CAP_NET_RAW` on an SCTP-capable kernel. Run the same test binary
with `--ignored carrier_over_raw_ip` in a private network namespace with
loopback up and `CAP_NET_RAW`. The two raw tests require opposite privileges.

The `quic::messages` tests need no setup except these ignored ones:

- `a_low_system_limit_is_refused_at_creation` runs on Linux in an IPC namespace
  of its own (`unshare -Uri`). Write 1024 to `/proc/sys/kernel/msgmax` and
  `/proc/sys/fs/mqueue/msgsize_max` there and set `CHARON_LOW_MESSAGE_LIMITS`.
- `queues_are_unsupported_without_the_module` runs on FreeBSD before `mqueuefs`
  is loaded. The other POSIX queue tests need the module.

`windows_handle_frame_widths_fit_the_room` checks the count and socket
bitmap, aligned record offsets and exact frame length.
`windows_handle_frame_bounds_and_unique_ownership` proves that each
accepted ordinary value fits, differs from every earlier value and
leaves earlier entries intact. The Windows receive adopts only after
the complete frame passes validation. The caller vouches for ownership
and provider provenance.

`hyperv_ports_are_exactly_the_template_services` covers every port and
every GUID: a port maps to the template service that carries it, and only
template services map back. The negative control
`hyperv_ids_do_not_all_have_ports` claims that every GUID has a port.

## Writing a proof

- Put harnesses in `tests/kani/<platform>/` and declare them as a gated
  `mod proofs` in the module under test. Normal builds and Clippy omit them.
- Name a harness after the property, as a sentence (`granules_fit_the_mapping`),
  and write the property in its doc comment.
- Constrain inputs with `kani::assume` to the states the code can reach,
  and say in a comment why each constraint is not hiding a real case.
- Prefer one operation from any valid state over long operation sequences.
  Build the arbitrary valid state in a helper (`any_valid_table`) and check
  the invariant in another (`check_free_list`), so every operation's proof
  ends by re-checking it.
- Where a value must be fixed for the solver, use a const generic and one
  harness per value, and say why in the comment.
- Pure arithmetic hidden in a method that also maps memory or calls the
  kernel is moved into a free function the proof can call (`mapped_len`,
  `granule_offset` in `slab.rs`).
- A new harness gets a negative control: break the code it covers, see it
  fail, and restore the code. Mention the control in the commit message.

## Reading a failure

`cargo kani --lib --harness <name>` prints `VERIFICATION:- FAILED` and
the failed assertion with its file and line. To reproduce it as an
ordinary test:

```sh
cargo kani --lib --harness <name> -Z concrete-playback --concrete-playback=print
```

prints a `#[test]` that feeds the counterexample's values to the harness;
`--concrete-playback=inplace` adds it to the source. Debug it like any
failing test, then delete the generated test or turn it into a regular
regression test.

Kani also prints warnings for unsupported constructs on the
allocation-failure path of `Vec` and `Box` (`handle_alloc_error`). They
are reached only if allocation fails, which Kani does not model, and do
not affect the result.

## Setup

```sh
cargo install --locked kani-verifier
cargo kani setup                # downloads Kani's own nightly toolchain and CBMC
cargo kani --lib                # every harness
```

Kani brings its own toolchain, so the crate's `rust-version` and the
stable toolchain are unaffected. Version 0.68.0 was used for the results
above.
