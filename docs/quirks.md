# Operating-system quirks

Places where a kernel's behaviour conflicts with a promise charon makes,
and how the user chooses what gives. The design is in
`docs/architecture.md`; the rule for adding an entry is in `AGENTS.md` §10.

## Policy

A **quirk** is behaviour of an operating system that charon cannot hide
without a cost the user would notice: waiting with no bound, leaking
memory, copying, falling back to a slower path, or refusing an operation.
Charon never pays such a cost on the user's behalf without saying so.

Routing down the backend chain is not a quirk: when a backend is missing,
fails its probe or fails to start because of the environment, the next tier
takes the operation without notice, provided it keeps every guarantee the
operation names (`AGENTS.md` §8). A "slower path" here means degrading an
operation on any tier, such as a copying send in place of a zero-copy one;
an operation that names a mechanism is `Unsupported` where it is missing.

- **The user decides.** Each quirk with more than one acceptable answer has
  a flag in `charon::quirks::Quirks` (a `bitflags` set in
  `Config::quirks`). A choice that needs a value as well as a flag gets a
  typed field next to it in `Config` (a `Duration`, or a `bitbybit` field
  if several small values belong together).
- **The empty set is the default.** Each default is the answer that keeps
  charon's documented guarantees exactly; a flag opts into the alternative.
  Adding a quirk never changes what an existing configuration does.
- **Every quirk is documented here** with the behaviour, the promise it
  threatens, the options, the default and why, and the tests that pin each
  side against the real kernel.
- **A limit with only one sound answer is not a choice.** It is handled
  explicitly (an error, a reported capacity) and listed under "Limits" below,
  so it is never silent.

## Q1: a zero-copy send's buffer is released by the peer

**Backend:** io_uring (`SendZeroCopy`, `IORING_OP_SEND_ZC`), Linux 6.0 and
later.

**What the kernel does.** It posts the send's result with
`IORING_CQE_F_MORE`, then a notification with `IORING_CQE_F_NOTIF` once it
no longer reads the buffer. For TCP that is when the peer has acknowledged
every byte taken from the buffer. A peer that keeps the connection open but
stops reading closes its receive window; TCP then probes the window
indefinitely, and the notification never comes.

**What it threatens.** The engine hands a buffer back only after the last
native access, so a zero-copy send stays in flight until the notification
(the driver holds the result back until then):

- **Inside the scope:** the operation counts against `Engine::capacity`, and
  cancelling it once the result has arrived does nothing; the kernel has
  nothing left to cancel. When the peer reads, the operation completes with
  the bytes sent (`Completed(n)`, possibly short), not `Canceled`.
- **At teardown:** `Engine::scope` cancels everything and waits for every
  buffer, so a stalled peer keeps it from returning.

**Options.**

| Choice | Behaviour | Cost |
|---|---|---|
| Wait (default) | Teardown waits for the notification, however long the peer takes | `Engine::scope` can block for as long as the peer stalls |
| `Quirks::LEAK_UNRELEASED_ZERO_COPY` | Once every operation still in flight is such a send, teardown waits at most `Config::release_grace` (default 5 s), then leaks them and returns | The leaked buffers are never freed (up to `capacity` × buffer size per teardown) |

The bound applies only while nothing but sends awaiting their notification
is left, so it never cuts short an ordinary cancellation (by construction:
the driver's count of held sends must equal the operations in flight; no
test pins this side yet). A ring without
`IORING_FEAT_EXT_ARG` cannot time a wait, so io_uring refuses zero-copy sends
on it (`Unsupported`); every kernel with `SEND_ZC` has the feature.

**What leaking means.** Leaking never frees: a `Heap` buffer's allocation
stays allocated, and a `SlabSlice` stays counted by its `Slab`, whose drop
then leaves the mapping in place (`a_leaked_slice_keeps_the_mapping` in
`slab.rs`). The kernel finishes the send from the leaked pages when the peer
reads; the notification goes to a ring that no longer exists.

**Why waiting is the default.** It is the guarantee `Engine::scope` makes
everywhere else: when it returns, every buffer it was given is either back
with the user or released by the kernel. A leak is a cost the user should
choose knowingly; a stalled peer needs a connection that stays open while
its reader stops, which an application can usually rule out or bound itself.

**Pinned by** (io_uring, real kernel, a loopback peer with a 256 KiB receive
buffer that does not read, and a 4 MiB send):

- `zero_copy_holds_the_buffer_until_a_stalled_peer_reads`: the result is
  held, a cancel changes nothing, and the peer's reading completes it with
  the short count it sent.
- `teardown_waits_for_zero_copy_release_by_default`: the scope returns only
  after the peer starts reading. Control: with the bound applied to the
  default and no grace, it returns after 9 ms and the test fails.
- `teardown_can_leak_unreleased_zero_copy_buffers`: with the flag, the scope
  returns after the grace although the peer never reads. Controls: with the
  deadline ignored, or the driver not counting held sends, the scope hangs.
- `teardown_does_not_wait_out_the_grace_needlessly`: with the flag and a
  30 s grace, a send whose peer reads still ends the scope at once.

## Limits

Kernel limits charon reports instead of working around.

### io_uring ring size

`IORING_MAX_ENTRIES` is 32768 submission entries and the completion queue
is at most 65536. The engine asks for a completion queue four times the
submission queue, so that three entries per operation (result, zero-copy
notification, cancel) leave room for `Config::ring_entries` operations.
Above 16384 entries the cap of 65536 applies and the in-flight limit,
`(cq − 2) / 3`, falls below `ring_entries`; `Engine::capacity` reports the
real limit. More than 32768 entries is rejected with `InvalidInput` by
`Engine::scope` instead of being shrunk (`IORING_SETUP_CLAMP` is not used).
Pinned by `oversized_rings_are_rejected_not_shrunk` (control: without the
check the scope silently starts without io_uring) and, for every queue
size, the Kani proof `capacity_leaves_room_for_every_entry`.

### File-range copies across file systems

`copy_file_range(2)` copies between two file systems only when both are of
one type that implements it (Linux 5.19 and later, and stable kernels the
change was backported to); otherwise it fails with `EXDEV`, which charon
reports as `ErrorKind::CrossesDevices` rather than copying through user
space itself. A caller that wants the copy anyway reads and writes.
Between Linux 5.3 and 5.18 the kernel copied across file systems itself,
and on some virtual file systems reported success without copying; charon
cannot detect that and does not try. Pinned by
`copy_file_range_reports_crossing_file_systems` (a memfd to `/dev/shm`;
control: without the `EXDEV` mapping the kind is `Other`).

### Memory advice on part of a page, or on pinned pages

`madvise(2)` acts on whole pages and rounds a range out to them, so advice
for a buffer that does not start on a page boundary and span whole pages
would reach the memory beside it; `MADV_DONTNEED` would empty it. On
hugetlb pages it rounds the other way, down to whole huge pages, so advice
for part of one would quietly do nothing. The page is the one mapping the
buffer (`MemorySource::page_size`; 2 MiB for a `PageSize::Huge` slab).
`MemAdvise` rejects such a buffer with `InvalidInput` instead of advising
less or more than it. And after `MADV_DONTNEED` on a slab pinned in
io_uring's buffer table, the process maps fresh pages while the table keeps
the old ones, so fixed reads and writes would use bytes the buffer no
longer shows; `DontNeed` on pinned memory is rejected with `InvalidInput`
too (other advice keeps the pages and is allowed), and registering a slab
while a `DontNeed` on it is in flight reports `Busy` until it completes.
Pinned by
`mem_advise_rejects_buffers_that_are_not_whole_pages` (control: without the
check the half-page buffer is accepted),
`mem_advise_rejects_parts_of_huge_pages` (a source claiming huge pages; no
real hugetlb slab without a reserved pool; control: with the base page
size the 4 KiB granule is accepted),
`mem_advise_refuses_dont_need_on_pinned_slabs` (control: without the check
it is accepted) and `dont_need_splits_a_pinned_page_from_its_mapping`, the
kernel's side (control: with `Cold` in place of `DontNeed` the page keeps
its bytes and the test fails), and
`register_slab_refuses_while_dont_need_is_in_flight` (control: without the
check the slab is pinned, and a fixed write was seen to send the old
bytes).
