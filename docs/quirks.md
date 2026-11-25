# Operating-system quirks and opt-ins

Places where a kernel's behaviour conflicts with a promise charon makes,
and how the user chooses what gives. The design is in
`docs/architecture.md` (decisions 26 and 27); the rules are in `AGENTS.md`
§10 and §18. Promise ids (P1–P10) are those of the architecture's
"Contract".

## Policy

A **quirk** is behaviour of an operating system that charon cannot hide
without a cost the user would notice: waiting with no bound, leaking
memory, copying, falling back to a slower path, or refusing an operation.
Charon never pays such a cost on the user's behalf without saying so.

Routing down the backend chain is not a quirk: when a backend is missing,
fails its probe or fails to start because of the environment, the next
backend takes the operation without notice, provided it keeps every
guarantee the operation names (`AGENTS.md` §8). A "slower path" here means
degrading an operation on any backend, such as a copying send in place of
a zero-copy one; an operation that names a mechanism is `Unsupported`
where it is missing, unless the user opts into the degraded route.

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
- **A refusal is a default, not the end.** Where charon refuses today (the
  "Limits" below, the pool declining sockets), the refusal stays the
  default and an opt-in lifts it. Its tier (`AGENTS.md` §18) follows from
  what the alternative gives up: a `Quirks` flag (T1) only for one that
  keeps memory safety (P1), an `unsafe` call (T2) for one that does not,
  and a build `cfg` for hazmat (T3) and provably unsound (T4) routes.
- **A limit is a refusal, never damage.** An accepted operation that meets
  a system limit fails with `LimitReached` and `NoEffect`, its
  state unchanged. Where charon cannot make that failure `NoEffect`, the
  route is refused by default and a T1 flag may accept the damage
  (`docs/architecture.md`, decision 37).

## Opt-ins

Every opt-in, built or planned. A planned opt-in has no code and no
pinning tests yet; until it lands, its route is refused as described.

| Opt-in | Tier | Gives up | Status |
|---|---|---|---|
| Leak zero-copy buffers a stalled peer never releases (Q1) | T1 | P4 (teardown returns before the kernel's release; buffers leaked, never freed) | `Quirks::LEAK_UNRELEASED_ZERO_COPY` |
| `SignalWait` on Apple systems, taking the signal with `sigpending` and `sigwait` (Q2) | T1 | P6 (the engine thread blocks if another thread takes the signal first); the sender is not reported | `Quirks::SIGNAL_WAIT_MAY_BLOCK`; both sides verified on macOS |
| `SignalWait` for `Hangup` or `Terminate` on Windows: console close, log-off and shutdown reported, not taken (Q3) | T1 | P10 (the wait reports a signal it cannot take: the process still ends); the console handler's thread parks until it does | `Quirks::CONSOLE_END_NOTIFY_ONLY`; built, untested on both sides (no Windows run) |
| `SignalWait` for `Interrupt` on Windows, where Ctrl-C may be disabled unseen (Q4) | T1 | P10 (a wait accepted for an event the process may never get: it ends only when cancelled) | `Quirks::CONSOLE_INTERRUPT_MAY_NEVER_COME`; built, untested on both sides (no Windows run) |
| `ResolveDns` on the blocking pool, through the system resolver, which may wait without bound (Q5) | T1 | P8 (a worker blocks until the resolver returns; a running lookup cannot be cancelled; teardown waits for it) | `Quirks::DNS_MAY_BLOCK`; built on the Unix pool, both sides tested on Linux; Windows needs none (IOCP resolves natively, a tier that is an open decision until charon runs on Windows: `docs/architecture.md`, "Open decisions"); its pool does not resolve |
| `VmCommit` that only allows access, its pages coming on first touch (Q6) | T1 | P10 (a commit that does not secure the memory: a shortage later is the system's to handle, on Linux the OOM killer) | `Quirks::LAZY_COMMIT`; built on the Unix pool, both sides tested on Linux; the only commit on macOS, FreeBSD and DragonFly; Windows needs none (`MEM_COMMIT` charges the memory) |
| FreeBSD `OpenAt` that can create or truncate before failing at the descriptor limit (Q9) | T1 | P10 (a failure at a system limit can modify the file system) | `Quirks::OPEN_MAY_MODIFY_AT_FD_LIMIT`; both sides tested on FreeBSD |
| A copying send in place of `SendZeroCopy` where `SEND_ZC` is missing or unsupported by the socket family (`AF_UNIX`, `AF_CAN`, `AF_NETLINK`, `AF_ALG`) | T1 | P10 | Planned |
| Degrading zero-copy packet socket rings (`AF_XDP` UMEM, `PACKET_MMAP`) to copying socket paths | T1 | P10 | Planned |
| Operations that can wait on another party on the blocking pool (`Recv`, `Send`, `SendMsg`, `RecvMsg`, `SendHandles`, `RecvHandles`, `Accept`, `Connect`, `Timeout`; reads and writes on pipes and all socket families) | T1 | P8 (a worker can block until the peer acts or the deadline passes; teardown waits for it) | Planned |
| `RecvHandles` on macOS and Solaris/illumos, where `MSG_CMSG_CLOEXEC` is missing | T1 | P10 (setting `FD_CLOEXEC` via `fcntl` after `recvmsg` leaves a concurrent `fork`+`exec` inheritance window) | Planned (decision 48) |
| `RecvHandles` on macOS (XNU) when a peer sends more `SCM_RIGHTS` descriptors than fit in `msg_control` | T1 | P10 (on truncation, XNU may leak excess received descriptors into the receiver's descriptor table instead of closing them cleanly) | Planned (decision 48) |
| `RecvHandles` on Windows adopting a `DuplicateHandle`-transferred handle value sent over IPC | T2 | P1 (the caller vouches the IPC peer duplicated a valid unaliased handle into this process rather than forging or aliasing an existing handle value) | Planned (decision 48) |
| Rings over 32768 entries, clamped by the kernel | T1 | P10 (a parameter substituted) | Planned |
| `CopyFileRange` across file systems, copied through user space | T1 | P10 (a copy the operation does not name) | Planned |
| `MemAdvise` that keeps the bytes on a buffer that is not whole pages | T1 | P10 (advice reaches the neighbouring pages) | Planned |
| `MemAdvise` on part of a huge page | T1 | P10 (the kernel advises nothing) | Planned |
| `MemMap` into a reservation the CPU loads from and stores to | T2 | P1 (another mapping may write the file's pages under a live reference, a truncation take them away: `SIGBUS` on a load; the caller vouches neither happens, and for a writable view that nothing else reads them) | `vm::Vouch` (an `unsafe fn`) on `SyscallOp::MemMap`, into a `ReadWrite` reservation (readable and writable) or a `ReadOnly` one (read-only, no seals asked); the file must be a regular file reaching the range; populated for reading only (holes stay holes, so a store into one on a full filesystem raises `SIGBUS`, which the word does not cover); without it, `InvalidInput` as before. Built on Linux (pool), tested on every Linux primary; obligation proven sufficient for the granule table by `granules_are_backed_only_as_their_access_allows` (decision 35) |
| `MemMap` where the reservation's mapping cannot be named (no `CONFIG_ANON_VMA_NAME`): granules poisoned when the move is refused at the map-count limit (Q7) | T1 | P10 (a failure at a limit leaves the granules lost, `Uncertain`, instead of refused with no effect) | `Quirks::MAP_MAY_LOSE_GRANULES`; built (decision 37); both sides tested on Linux 7.3 without names (`maps_need_names_or_q7`); the named path untested here |
| `MemAdvise(DontNeed)` on a buffer that is not whole pages | T2 | P1 (empties memory beside the buffer; the caller vouches it is theirs) | Planned |
| `MemAdvise(DontNeed)` on a pinned slab, and `register_slab` while one is in flight | T2 | P10 and the slab's pinned state (fixed transfers use the old pages, not what the buffer shows; the caller vouches it no longer needs them) | Planned |
| `RawFcntl` with a command in charon's per-system table, on a registered socket or file | T2 | P1 (the argument memory is the caller's to keep valid for the call; sizes checked against the table) | Planned (decision 44) |
| `RawFcntl` with a command charon does not know | T3 | P1, unverified: the command's use of its argument | Planned (decision 44) |
| `RawIoctl` on a registered socket or file | T3 | P1, unverified: the driver touches only the memory the request names and keeps no pointer; engine-owned state (`FIONBIO`) left alone is the caller's obligation | Planned (decision 44) |
| `RawUringCmd` (`IORING_OP_URING_CMD`) | T3 | P1, unverified: the driver touches only the memory the command names, and none after it completes | Planned (decision 44) |

The partial-page `DontNeed` case is T2 because it zeroes memory charon
does not own, which may be a live Rust value. The pinned-slab case is T2
as well, although no memory is freed early: pinning says the pages are
needed, and `DontNeed` says they are not, so the request contradicts a
state the caller set up through the type system, and only the caller can
say which one holds (ruled by the user: "Pinning basically says 'I need
this' while the Madvise goes against it, so I will put that into T2").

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

## Q2: signal waits on Apple systems

**Backend:** kqueue on macOS and the other Apple systems (`SignalWait`).

**What the kernel does.** `EVFILT_SIGNAL` reports that a signal was sent
to the process, even a blocked one, but does not take it: it stays
pending, and only a call that takes it ends its delivery. FreeBSD and
DragonFly have `sigtimedwait(2)`, which with a zero timeout takes a
pending signal of a set or returns `EAGAIN`; the kqueue driver uses it
there. Apple systems lack it, and their `sigwait(3)` waits until a signal
of the set is pending. On macOS, `pthread_kill` makes the signal pending
on the targeted thread without waking its `EVFILT_SIGNAL` registration.

**What it threatens.** P6: the engine thread does not block. The only
route is to ask `sigpending(2)` which signals are pending, then
`sigwait` for one of them. Another thread that takes the signal between
the two calls (its own `sigwait`, or a thread that unblocks it) leaves
`sigwait` waiting until the next signal of that kind, with the engine
thread blocked. Apple's `siginfo` is not reported by `sigwait`, so
`SignalInfo::origin` is `None`.

**Options.**

| Choice | Behaviour | Cost |
|---|---|---|
| Refuse (default) | `SignalWait` on Apple systems is `Unsupported` (the coverage matrix shows `R T1`) | No signal waits there |
| `Quirks::SIGNAL_WAIT_MAY_BLOCK` | The kqueue driver takes the first pending signal of the set with `sigwait`. While waits are active it caps the time spent in `kevent` at 10 ms to check for thread-directed signals. | Periodic wakeups while an opted-in wait is pending. Another thread taking the signal can make `sigwait` block. No sender reported. |

**Why refusing is the default.** P6 is what lets an application drive the
engine from an event loop; a caller who knows no other thread takes the
signals (the usual case: they are blocked everywhere, and nothing calls
`sigwait`) gives up nothing by opting in, and says so with the flag.

**Pinned on macOS** by `tests/sigterm.rs`. With `SIGTERM` blocked, the
default refuses the wait. With the flag, kqueue reports a process-directed
`SIGTERM`, `sigpending` sees it, and `sigwait` returns it without sender
information. `a_thread_directed_signal_completes_a_blocking_wait` checks
that a signal sent with `pthread_kill` also wakes a blocked engine.

The other thread can be a second charon engine waiting for the same
signal: both kqueues report it, both see it pending, and one engine's
`sigwait` blocks. Opt in only where a single engine waits for each
signal and no other code takes them.

## Q3: console close, log-off and shutdown on Windows

**Backend:** the I/O completion port on Windows (`SignalWait` whose set
has `Signal::Hangup` or `Signal::Terminate`).

**What the system does.** Windows has no signals; a console process gets
control events, delivered to its handlers (`SetConsoleCtrlHandler`) on a
thread the system starts. Charon maps them: `CTRL_C_EVENT` to
`Interrupt`, `CTRL_BREAK_EVENT` to `Quit`, `CTRL_CLOSE_EVENT` to
`Hangup`, and `CTRL_LOGOFF_EVENT` and `CTRL_SHUTDOWN_EVENT` to
`Terminate`. A handler that reports Ctrl-C or Ctrl-Break handled stops
it from ending the process, so those two are taken like a blocked
signal: pending until a wait takes it. Close and shutdown end the
process whatever the handler does: once a handler returns, the system
ends the process, and a handler that does not return is cut off after
the system's grace (Microsoft's `HandlerRoutine` documentation:
`SPI_GETHUNGAPPTIMEOUT`, 5000 ms, for close; for shutdown
`SPI_GETWAITTOKILLTIMEOUT`, 5000 ms, or in a service
`SPI_GETWAITTOKILLSERVICETIMEOUT`, 20000 ms). Log-off and shutdown
reach only services, since interactive programs are gone by then, and a
service outlives a log-off: its default handler does not end it.

**What it threatens.** P10: a `SignalWait` takes the signal it reports,
so the process goes on. For close and shutdown nothing can take it; a
wait can only report it, with the process ending soon after. Log-off is
reported and then left to the default handler (ruled by the user,
"Notify, don't park"), which keeps a service running; it shares
`Terminate` with shutdown, so a wait cannot tell them apart.

**Options.**

| Choice | Behaviour | Cost |
|---|---|---|
| Refuse (default) | A wait whose set has `Hangup` or `Terminate` is `Unsupported` on Windows (the coverage matrix shows `N T1`: `Quit` is native; `Interrupt` needs Q4), and charon's handler leaves these events to the default | No notice of close, log-off or shutdown |
| `Quirks::CONSOLE_END_NOTIFY_ONLY` | The wait is accepted. While one is in flight, charon's handler marks the signal pending and wakes the engines. For close and shutdown it then parks its thread, so the process has until the grace runs out, or until it exits by itself, to act on it; for log-off it returns `FALSE` to the default handler | Close and shutdown are reported, not taken: the process ends regardless, and the handler's thread never returns. One engine's armed wait arms the handler for the whole process |

**Why refusing is the default.** A wait that completes reads as "the
signal was taken, carry on"; here it means "the process is about to
end". The flag says the caller knows the difference.

`ProcessControlBlock::block_signals` accepts `Hangup` and `Terminate`, as
it must for a wait to be submitted, but blocking them changes nothing:
only an armed wait (one in flight under the flag) makes the handler act
on their events. A wait for a set mixing them with `Interrupt` or `Quit`
needs the flag as a whole; no signal is dropped from it silently.

**Not pinned:** no test runs on Windows. The code is type-checked for
`x86_64-pc-windows-msvc`; neither side has run, including the claims
that a handler returning `TRUE` for Ctrl-C keeps the process alive, that
the system ends the process once a close handler returns, and its grace
periods (read in the documentation, not measured).

## Q4: Ctrl-C waits on Windows

**Backend:** the I/O completion port on Windows (`SignalWait` whose set
has `Signal::Interrupt`).

**What the system does.** Ctrl-C reaches a console process's handlers
only if nothing disabled it, and Microsoft's documentation
(`SetConsoleCtrlHandler`, "CTRL+C and CTRL+BREAK Signals", "Process
Creation Flags") lists three ways it can be:

- the console's input buffer without `ENABLE_PROCESSED_INPUT`
  (`SetConsoleMode`): Ctrl-C is then keyboard input, not a signal. The
  mode belongs to the console, so any process attached to it can change
  it at any time;
- the process's ignore attribute, set by `SetConsoleCtrlHandler(NULL,
  TRUE)` and inherited by child processes, which a parent also sets by
  starting the process with `CREATE_NEW_PROCESS_GROUP` ("CTRL+C signals
  will be disabled for all processes within the new process group");
- a debugger that handles the `DBG_CONTROL_C` exception the system raises
  for a debugged process.

No documented call reads the attribute, and the input mode can change
after any check, so charon cannot tell at submit whether Ctrl-C can
come. It is the counterpart of an ignored signal, which kqueue refuses
at submit because it can read it. "CTRL+BREAK is always treated as a
signal" (same pages): Ctrl-Break (`Quit`) has none of this and stays
native.

**What it threatens.** P10: an accepted operation does what it names.
A wait for Ctrl-C in a process where it is disabled is accepted for an
event that never comes; it ends only when cancelled. Nothing blocks, so
P6 and P8 hold, and a cancel completes it, so P2 holds.

**Options.**

| Choice | Behaviour | Cost |
|---|---|---|
| Refuse (default) | A wait whose set has `Interrupt` is `Unsupported` on Windows; a set mixing it with `Quit` is refused as a whole | No Ctrl-C waits; `Quit` (Ctrl-Break) waits work |
| `Quirks::CONSOLE_INTERRUPT_MAY_NEVER_COME` | The wait is accepted and takes Ctrl-C when it comes | The wait may never end, without notice; bound it with a `Timeout` beside it and cancel the one that loses |

**Why refusing is the default.** A wait that may silently never end
looks like one that just has not been woken yet; the caller who knows
how the process was started and that nothing turns processed input off
(a terminal program run from a shell) says so with the flag.

Blocking is not part of the choice: `block_signals` with
`Interrupt` still has charon's handler take Ctrl-C, flag or not, as a
blocked signal no one waits for stays pending on Unix. A process that
blocks it without the flag can no longer be interrupted by Ctrl-C, and
cannot wait for it either; block it only where a wait will follow.

**Not pinned:** no test runs on Windows. The code is type-checked for
`x86_64-pc-windows-msvc`; neither side has run, and the three ways and
Ctrl-Break's exemption are read in the documentation, not measured.

## Q5: name lookups may wait without bound

**Backend:** the blocking pool (`ResolveDns`), on Linux, macOS, FreeBSD
and DragonFly. No Unix kernel has an asynchronous resolver: io_uring,
epoll and kqueue have nothing to submit. Windows has one,
`GetAddrInfoExW` with a completion routine, which can be cancelled at
any time, so IOCP resolves natively, with no flag; this quirk does not
apply there.

**What the system does.** `getaddrinfo(3)` runs the C library's
resolver on the calling thread. It asks every source the system is
configured with, in order (`/etc/nsswitch.conf` on glibc: the hosts
file, DNS, and modules such as LDAP, multicast DNS or a VPN's), and
returns when one answers or all have given up. DNS gives up after its
configured timeouts and attempts (`resolv.conf`), but a module can wait
as long as it likes, and nothing in the call takes a deadline or can be
interrupted. The standard library's `ToSocketAddrs` runs the same call.

**What it threatens.** P8: no pool worker blocks forever. A lookup that
hangs keeps its worker until it returns. Cancelling the lookup takes it
back only while it is queued; once a worker runs it, the cancel has no
effect and the lookup completes when the resolver returns. Teardown
waits for every running lookup, so `Engine::scope` returns only then.

**Options.**

| Choice | Behaviour | Cost |
|---|---|---|
| Refuse (default) | No backend takes `ResolveDns`: it is `Unsupported`, returned intact | No name lookups through the engine |
| `Quirks::DNS_MAY_BLOCK` | The pool runs the lookup on a worker and completes it with the number of addresses found; `AddrBuf` keeps up to `AddrBuf::CAPACITY` (16), in the resolver's order, and reports how many there were | A hung lookup holds a worker, cannot be stopped once running, and holds up teardown |

**Why refusing is the default.** The pool's other work ends on its own;
a lookup ends when foreign code chooses to, and the engine cannot stop
it. The caller who knows the system's resolver answers (a host whose
lookups go to the hosts file and DNS) says so with the flag, and can
bound the wait with a `Timeout` beside it, cancelling the lookup if it
loses (which stops it only if it has not started).

Errors are kept apart: no address (`EAI_NONAME`, and glibc's
`EAI_NODATA` and `EAI_ADDRFAMILY` for none of the family asked) is
`NotFound`, a name server failing for now (`EAI_AGAIN`) is `TryAgain`,
and the system's own error (`EAI_SYSTEM`) keeps its `errno`. The other
`EAI_*` codes are not `errno` values, so those errors carry no OS code.
The standard library's resolver merges all of these into one, which is
why charon calls `getaddrinfo` itself.

**Pinned by** `name_lookups_need_the_opt_in` (refused on every Linux
primary, returned intact; control: a pool that ignores the flag takes
it) and `name_lookups_fill_the_buffer` (numeric IPv4 and IPv6
addresses, `localhost` from the hosts file, and a failure for the wrong
family that empties the reused buffer; control: a failure that keeps the
old addresses), with `addresses_past_the_capacity_are_counted_not_kept`
under Miri and the Kani proof `addresses_are_kept_in_order_and_all_counted`
(control: counting only what fits fails it). No test asks the network. **Not pinned:** a lookup that
hangs (no test can make the resolver hang without root), and the kqueue
targets (type-checked only).

## Q6: a commit may give access without memory

**Backend:** the blocking pool (`VmCommit`), on Linux, macOS, FreeBSD
and DragonFly. Windows commits with `MEM_COMMIT`, which charges the
memory against the commit limit and fails at once if it cannot; this
quirk does not apply there.

**What the system does.** A reservation is private anonymous address
space with no access (`mmap(2)` with `PROT_NONE`). Making granules of
it readable and writable (`mprotect(2)`) succeeds whenever the system's
overcommit policy allows it, which on Linux by default (heuristic
overcommit) is almost always, and no page exists until it is touched.
If memory is short at that touch, the fault cannot fail: Linux's OOM
killer ends a process, possibly this one. Under strict overcommit
(`vm.overcommit_memory = 2`), `mprotect` itself charges the memory and
fails with `ENOMEM` instead; the reservation is not `MAP_NORESERVE`, so
that this charge happens (unverified; see below).

**What it threatens.** P10: an operation does what it names. A commit
names memory the caller can use; access alone is not that.

**Options.**

| Choice | Behaviour | Cost |
|---|---|---|
| Populate (default) | Linux: `mprotect`, then `MADV_POPULATE_WRITE` (Linux 5.14), which maps every page and reports a shortage as `ENOMEM` (`ErrorKind::OutOfMemory`); a failed commit takes the access back and frees what it mapped: `NoEffect` if that worked, `Uncertain` if not. Before 5.14 the advice is unknown: the pool probes for it once at start-up (a call for zero bytes, which the kernel still checks) and without it refuses the commit at submit (`Unsupported`). macOS, FreeBSD and DragonFly have no call that maps pages and reports the failure, so there a commit is refused (`Unsupported`) | Every page is mapped (and zeroed) during the commit, on a pool worker |
| `Quirks::LAZY_COMMIT` | `mprotect` only: the commit completes once access is allowed | A shortage at first touch is the system's to handle |

**Why populating is the default.** It is the commit Windows gives, and
the only one that keeps the promise: once it completes, the memory is
there. The cost is time on a worker, not on the engine thread. Pages
the commit mapped can later be swapped out like any others, but not
taken away.

Decommitting takes the access away (`mprotect` with `PROT_NONE`) and
then frees the pages (`MADV_DONTNEED`), so recommitted memory reads as
zero. Linux keeps the commit charge of a once-writable private mapping
until it is unmapped, so under strict overcommit a decommit frees pages
but not charge, until the reservation is dropped. Each commit or
decommit of part of a reservation splits its mapping, which counts
towards `vm.max_map_count`. On the kqueue systems `MADV_DONTNEED` is a
hint that may keep the pages, so `VmDecommit` is planned there.

**Pinned by** `commits_populate_unless_lazy` (pages resident after a
default commit and not after a lazy one, on every Linux primary,
through `/proc/self/pagemap`; controls: a pool that ignores the flag,
and a commit that skips populating, each fail it), and
`zero_length_advice_is_still_checked` (the start-up probe's claim;
control: an unknown advice for zero bytes is refused). On macOS,
`lazy_commit_requires_the_opt_in_and_cannot_decommit` checks the default
refusal, the successful opt-in and preservation of the committed granule
after a rejected decommit. `committed_granules_carry_transfers` writes and
reads back a pattern through lazily committed buffers on Linux and macOS.
A commit that runs out of memory is untested because exhausting memory is
unsafe. FreeBSD receives cross-target checks. **Unverified,** read from the
kernel source (`mm/mprotect.c`, `mprotect_fixup`) and not tested, since
no test here can switch the system to strict overcommit: that
`mprotect` charges the memory under strict overcommit, and that a
decommit keeps the charge once the pages have been touched.

## Limits

Kernel limits charon reports by default instead of working around. Each
one's opt-in, when it lands, is listed under "Opt-ins" above; the text
below is today's behaviour.

### Descriptors

At the process's limit of descriptors (`RLIMIT_NOFILE`, `EMFILE`) or the
system's (`fs.file-max`, `ENFILE` on Linux), an operation that creates one
fails with `LimitReached` and `NoEffect` by default. An operation whose
backend keeps a duplicate of its target
(the pool, readiness pollers, io_uring for a directory) meets the limit
at `submit` and comes back rejected with `LimitReached`, intact
(decision 37). Pinned by `tests/limits.rs` on each primary.

**Q9 (FreeBSD).** `openat` allocates the file structure, looks up or
creates the file, and truncates it if requested before installing the
descriptor. When installation fails with `EMFILE`, the change can survive.
By default `OpenAt` refuses dispositions that create or truncate, with
`Unsupported` and the operation intact. With
`Quirks::OPEN_MAY_MODIFY_AT_FD_LIMIT`, the pool accepts those dispositions
and reports `LimitReached` with `Uncertain` on `EMFILE` (P10).
`OpenExisting` remains available. `tests/limits.rs` checks default refusal
and an opted-in creation that survives `EMFILE` on FreeBSD. [FreeBSD `openatfp`](https://cgit.freebsd.org/src/tree/sys/kern/vfs_syscalls.c?h=releng/15.1#n1163)

### Commits

A `VmCommit` past the data limit (`RLIMIT_DATA`) or the limit of
mappings, and a `VmDecommit` at the limit of mappings, fail with
`LimitReached` and `NoEffect`: `mprotect` may stop part-way through a
range, and the worker sets the whole range back before reporting
(decision 37). No opt-in: nothing is lost. Pinned by `tests/limits.rs`
on each primary (the data limit; the limit of mappings is not
reachable here).

### Locked memory

A `SendZeroCopy` past the locked-memory limit (`RLIMIT_MEMLOCK`, unless
the process has `CAP_IPC_LOCK`) fails with `LimitReached` and
`NoEffect`, nothing sent; `Engine::register_slab` returns
`LimitReached` with nothing pinned (decision 37). No opt-in: nothing is
lost. Pinned by `tests/limits.rs` on io_uring.

### File size

At the file-size limit (`RLIMIT_FSIZE`, or the file system's maximum), a
`Write`, `CopyFileRange` or `Splice` into a file that crosses the limit
can complete short at the limit (`Completed(n)`). FreeBSD ZFS can instead
refuse the whole write with `EFBIG`. A transfer starting at or past
it, or a `Fallocate` reaching past it, fails with `EFBIG`
(`ERROR_FILE_TOO_LARGE` on Windows), which maps to `LimitReached` with
`NoEffect`. On Unix the kernel also raises `SIGXFSZ` at `RLIMIT_FSIZE`,
and its default action ends the process.

- **Default:** charon leaves `SIGXFSZ` alone. Where the kernel raises it
  the process ends. Observed on Linux 7.3: every such transfer on the
  epoll and pool primaries, and `CopyFileRange` behind io_uring (it runs
  on the pool); io_uring's own `Write`, `Fallocate` and `Splice` fail with
  `LimitReached` and nothing ends the process. That split is the kernel's,
  not a promise.
- **Opt-in:** `ProcessControlBlock::ignore_file_size_signal(&'static self)`
  sets `SIGXFSZ` to `SIG_IGN` if its action is `SIG_DFL` (a handler the
  process installed stays), so every such transfer fails with
  `LimitReached` and `NoEffect`. The cost: the action belongs to the
  process and is inherited across `fork` and `exec`, so programs it
  starts afterwards get `EFBIG` at their limit instead of ending. Not the
  default because it changes signal state of the process and its
  children, which code that never asked would see (§18 "The default is
  the contract"; ruled 2026-11-19, journal `COMPLETION-ENGINE:0096`).
  The action is read on every call, never cached; reading and setting
  are two calls, so a handler another thread installs between them is
  replaced.
- **Why `NoEffect` holds (Linux):** the limit is checked before anything
  changes. Writes and splices into a file go through
  `generic_write_checks` and `generic_write_check_limits`
  (`fs/read_write.c`), file-range copies through
  `generic_copy_file_checks`, which calls the same; a splice that fails
  there leaves its bytes in the pipe (pinned). `Fallocate` relies on the
  file system: shmem (`mm/shmem.c`, `shmem_fallocate`) calls
  `inode_newsize_ok` (`fs/attr.c`) before allocating; tested on memfd
  only, other file systems unverified. The macOS and FreeBSD limit tests
  cover writes with kqueue and with the pool alone.
  Windows' `ERROR_FILE_TOO_LARGE` as `NoEffect`: unverified.
- **Pinned** by `tests/limits.rs` on each Linux primary: a forked child
  per transfer without the call (killed or refused as above) and with it
  (refused, file length and pipe unchanged); in the main process, after
  the call, `Fallocate`, `Write`, `CopyFileRange` and `Splice` (io_uring)
  at and across the limit; and a program started with `exec` before the
  call (`SIGXFSZ` at its default) and after it (in its `SigIgn` mask).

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
buffer (`KernelSource::page_size`; 2 MiB for a `PageSize::Huge` slab).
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

### Files mapped into a reservation

`MemMap` maps only regular files and block devices: mapping a socket or
a character device calls its driver, which may wait, so the pool
declines them and no backend takes the operation (`Unsupported`). It
maps only into a `KernelOnly` reservation, whose slices the CPU never
loads from: another mapping may write a file's pages and a truncation
may take them away (`SIGBUS` on a load, `EFAULT` for the kernel). A
read-only CPU view of a memfd sealed against writing and shrinking is
Native: a `ReadOnly` reservation maps it `PROT_READ` after checking the
seals and size at submit (decision 35; pinned by
`sealed_memfds_refuse_writes_and_shrinking`, refusals by
`read_only_views_refuse_unsealed_files`). A CPU view of any other file
is planned behind T2; a `ReadWrite` reservation refuses a file with
`InvalidInput`.

A failed `mmap(2)` with `MAP_FIXED` can leave a hole where the old
mapping was (seen for a socket on Linux 7.3), and a hole in a
reservation could be filled by any other mapping of the process. So
`MemMap` maps where the kernel chooses first and moves the mapping onto
the granules; if the move fails, or `MemUnmap`'s `MAP_FIXED` fails, the
range is reserved again with `MAP_FIXED_NOREPLACE`, which replaces
nothing. When even that fails, something charon does not own may lie
there: the granules are poisoned, never changed again, and left mapped
when the reservation is dropped. Today it fails also when the move was
refused before touching the granules (the map-count limit,
`vm.max_map_count`, is checked before the destination is unmapped): the
reservation's own mapping is still there, and from outside it looks
like anyone's. So the reservation's mapping carries a unique name
(decision 37), checked on `ENOMEM`: a refusal at the limit fails with
`LimitReached` and `NoEffect` and the granules stay reserved. Without
names `MemMap` is `Unsupported` unless the caller sets Q7 and accepts
the poisoning. A residual: a mapping remade over granules
(`MemUnmap`) is named again, and if that naming fails, those granules
are poisoned by a later refusal at the limit, as without names. The cost is their address space, until
the process ends; no opt-in trades it back, since replacing what lies
there could unmap another owner's memory. Pinned by
`refused_files_leave_granules_reserved` (a read-only file is refused
before anything moves), `reserving_again_replaces_nothing` (a hole is
reserved again; a range with anything mapped in it, the reservation's
own mapping included, is refused and left as it was) and
`poisoned_granules_stay_behind`. **Not pinned:** a failed
move itself, which no test can provoke.

### Link timeouts on worker-only operations

The kernel arms an `IORING_OP_LINK_TIMEOUT` only once the operation it
bounds returns from its first attempt (`__io_issue_sqe`). Opcodes whose
`prep` sets `REQ_F_FORCE_ASYNC` make that attempt in an io-wq worker and
block in it, so the deadline is armed after the operation ended and never
fires: a splice or tee from an empty pipe waits for ever. A `LinkTimeout`
directly after `Shutdown`, `Statx`, `MkdirAt`, `UnlinkAt`, `RenameAt`,
`FsSync`, `Fallocate`, `Splice`, `Tee`, `MemAdvise`, or an `OpenAt` that
may create or empty a file, is rejected with `Unsupported` instead of being
accepted as a deadline that does not hold; the chain comes back intact. No
opt-in lifts it: an unbounded deadline is no route at any tier. Cancelling
the bounded operation by its ticket still works. Pinned by
`a_link_timeout_cannot_bound_a_worker` (the kernel's side, below the
engine: no completion 200 ms past a 20 ms deadline, then the splice's
cancel ends both) and `a_link_timeout_after_worker_only_work_is_refused`
(control: without the check the fsync chain is accepted). Only splice and
tee are seen blocking here; the rest of the list is read from the kernel
source (`io_uring/fs.c`, `sync.c`, `statx.c`, `advise.c`, `net.c`,
`openclose.c`), not pinned.

### Signal waits and other threads' signal masks

The kernel hands a signal sent to the process to any thread that does not
block it, and a signal sent to one thread to that thread; either is then
delivered the usual way (its handler, or its default action: `SIGTERM`
ends the process) and a signalfd never sees it. `SignalWait` therefore
needs its signals blocked on every thread. Charon can read only the
submitting thread's mask: a signal not blocked there is rejected with
`InvalidInput`; the other threads are the caller's to keep, by blocking
the signals on the main thread before any other thread starts
(`ProcessControlBlock::block_signals`; threads inherit the mask, the engine's
pool workers included). Charon offers only signals sent from outside the
running code (`Signal`): `SIGKILL` and `SIGSTOP` cannot be blocked, the
fault signals belong to the faulting instruction. Real-time signals are
named by their offset from `SIGRTMIN()` (`RealtimeSignal`), since the C
library keeps the numbers below it; an offset past `SIGRTMAX()` is
refused with `InvalidInput` by `SignalBuf::new` and
`block_signals`. Standard signals do not queue, so for them a wait
promises one signal taken, not a count; real-time signals queue, and each
one sent ends its own wait, in order, with its `sigqueue` value
(`realtime_signals_queue_with_their_values`, control
`standard_signals_do_not_queue`). Every number the process can wait for
decodes back to its signal, so a record taken is never dropped as unknown
(Kani `numbers_round_trip`, and `every_signal_round_trips_in_this_process`
against this C library's range). No opt-in: a wait for a signal
delivered elsewhere has no route. Pinned by
`a_signal_not_blocked_here_is_rejected` (control: without the check the
wait is accepted), and by the `sigterm` test binary (`tests/sigterm.rs`,
its own process with no harness threads): a `kill -TERM` from another
process ends the wait on io_uring and on epoll, reporting `SI_USER` and the
sender's pid (control: one thread started before `SIGTERM` is blocked, and
the signal ends the process).

On kqueue the same rules hold, with the signal taken by the driver
instead of read from a signalfd. One `EVFILT_SIGNAL` registration per
signal serves every wait for it; its event wakes the waits whose set has
the signal, each of which takes one with a zero-timeout `sigtimedwait`,
and a wait takes one already pending when it starts, which no event
would report. FreeBSD's real-time range, 65 to 126, comes from its
`sys/signal.h`, since the `libc` crate defines no `SIGRTMIN` there;
DragonFly has none wired up yet, so a real-time signal is refused there
with `InvalidInput`, as on Apple systems, which have none. DragonFly is
not among the `check-targets` targets, so its code is not even
type-checked. A signal the process ignores is refused at submit with
`InvalidInput`: `SIG_IGN`, or the default action of `Child`,
`WindowChange`, `Urgent` and `Io`, whose default is to ignore. FreeBSD
discards such a signal when it is sent, blocked or not
(`kern.sig_discard_ign`, on by default), after `EVFILT_SIGNAL` has
reported it, so the wait would never end (read in `sys/kern/kern_sig.c`,
`tdsendsignal`); install a handler, even an empty one, to wait for it.
Charon reads the action only at submit: setting `SIG_IGN` while a wait
is in flight can leave it waiting until cancelled. Apple systems are
assumed to discard the same way; not checked. `tests/sigterm.rs` pins
process-directed delivery on macOS with Q2 and on FreeBSD through
`sigtimedwait`, including the sender PID. The native macOS test
`a_thread_directed_signal_completes_a_blocking_wait` pins thread-directed
delivery. FreeBSD's thread-directed delivery and real-time range remain unverified.

On Windows the signals are console control events (Q3 has the mapping).
Charon installs one console handler for the process, the first time
`ProcessControlBlock::block_signals` is called; "blocked" is then
process-wide, since Windows has no per-thread mask, and a wait for a
signal not blocked is rejected with `InvalidInput`. The handler gets no
context from Windows, so it reaches the block through one static
pointer, set by that first call (hence `&'static self`); blocking through
a second block is refused with `InvalidInput`. Signals no console event stands for, the
real-time ones included, are refused with `InvalidInput` by
`SignalBuf::new` and `block_signals`. The handler runs on a
thread of the system's: it only marks the signal pending and posts a
packet to the completion port of every engine with a wait in flight,
whose list it reads under a read lock that each engine takes for writing
to remove its port before the port closes; the engine's thread takes the signal and writes the
record. Standard signals do not queue here either: Ctrl-C pressed twice
before a wait takes it is pending once. Windows could count the presses,
but Unix cannot count a standard signal, and a wait promises the same on
every system, so the pending state is one bit per signal (ruled by the
user: "pick the lowest common denominator to give consistent
semantics"). `SignalInfo::origin` is `None`. All of this lives in the
`ProcessControlBlock` every engine borrows (AGENTS.md §11). The blocked
set is one atomic word that only grows (`fetch_or`); the pending set is
another, set by the handler with `fetch_or` before it reads the port
list, and taken by an engine with `fetch_update` after it has listed its
port, so either the engine sees the signal or the handler posts to its
port; the armed waits are atomic counts. Only the port list is behind a
lock, a read-mostly `RwLock`. The loom models in `sys::console` check
that no wait misses a signal and no port is posted to after it is
removed, under every interleaving (control: reading the list before
setting the signal pending fails both). Ctrl-C, which can be disabled unseen, is Q4. Limits
charon cannot see, so a wait can go on until cancelled: a process with
no console (a GUI program) gets no events, and a service gets only
log-off and shutdown; and a handler other code registers later is
called before charon's and can end the event there. Not pinned, since
no Windows test runs here.

### Signal waits in chains

Every signal sent to the process, wanted or not, wakes each signalfd's
wait queue, and io_uring then reads the signalfd again; after 128 such
attempts (`APOLL_MAX_RETRY`) it completes the read with `EAGAIN`. Charon
absorbs this: the io_uring driver submits the wait again, under the same
ticket, unless it was cancelled meanwhile, in which case it ends as
cancelled. A link cannot follow a request submitted again, so
`submit_chain` refuses a chain holding a `SignalWait` with `Unsupported`,
intact. No opt-in: bound a wait with a `Timeout` beside it and cancel the
one that loses. Pinned by `a_wait_outlasts_unwanted_signals` (300
real-time signals before the wanted one; control: without the retry it
fails with `WouldBlock`), `a_wait_given_up_on_and_then_cancelled_ends`
(control: without the cancel mark the wait is submitted again and the
engine never finishes) and `a_wait_cannot_be_linked` (control: without the
check the chain without a link timeout is accepted).

### Socket families and privileges

Each OS limits which socket families (`AF_*`) and socket types (`SOCK_*`)
it supports (`docs/sockets.md`, decision 47):

- **Stream-only `AF_UNIX` on Windows:** Windows implements `AF_UNIX` for
  `SOCK_STREAM` only; `SOCK_DGRAM` and `SOCK_SEQPACKET` are refused with
  `Unsupported`.
- **Privileged socket creation and binding:** `SOCK_RAW` (across IP,
  `AF_PACKET`, `AF_CAN`, `AF_NETLINK`, `AF_ROUTE`, `AF_NDRV`), `AF_XDP`,
  and privileged `AF_NETLINK` multicast/protocol sockets fail with
  `PermissionDenied` and `NoEffect` when required capabilities
  (`CAP_NET_RAW`, `CAP_NET_ADMIN`, `CAP_BPF`, root or `Administrator`)
  are missing.
- **No non-socket emulation:** an absent socket family (such as
  `AF_PACKET`/`AF_XDP` or `AF_CAN` on BSDs, macOS, Windows, Solaris or
  illumos) is compile-gated in Tiers 2–3 or refused as `Unsupported`,
  never emulated over `/dev/bpf*`, FreeBSD `Netmap` or STREAMS `DLPI`
  (P10).
- **`SendZeroCopy` per family:** `IORING_OP_SEND_ZC` does not run on
  every socket family (pinned as `Unsupported` for `AF_UNIX`; `AF_CAN`,
  `AF_NETLINK` and `AF_ALG` *unverified* until built) and returns
  `Unsupported` rather than falling back to a copying send unless the
  planned T1 opt-in is set.

### Cross-process handle and buffer transfers

`SendHandles` and `RecvHandles` (`docs/sockets.md`, decision 48; planned,
unexecuted and unverified by test here):

- **Linux `SCM_RIGHTS` and `io_uring` bounds:** `SCM_MAX_FD` caps each
  message at 253 descriptors; `AF_UNIX` `SOCK_STREAM` requires at least
  one payload byte alongside ancillary data; `IORING_OP_SENDMSG_ZC` does
  not carry `SCM_RIGHTS` (`Unsupported` or `InvalidInput`); and `io_uring`
  enforces fd/GC rules against passing `io_uring` ring fds or fixed-file
  indices inside `SCM_RIGHTS` (`InvalidInput`).
- **Receiver descriptor limits:** receiving `SCM_RIGHTS` past
  `RLIMIT_NOFILE` / `fs.file-max` reports `LimitReached` (and truncates
  or fails without adopting forged fds).
- **Missing `MSG_CMSG_CLOEXEC` (macOS, Solaris, illumos):** those systems
  lack atomic close-on-exec on `recvmsg`, so a post-hoc `fcntl(FD_CLOEXEC)`
  races a concurrent `fork`+`exec` (planned T1 opt-in).
- **XNU `msg_control` truncation (macOS):** sending more `SCM_RIGHTS`
  descriptors than fit in the receiver's control buffer can leak excess
  descriptors into the receiver's descriptor table instead of closing
  them (planned T1 opt-in).
- **Windows `AF_UNIX` has no `SCM_RIGHTS`:** `WSADuplicateSocketW`
  requires the target PID and creates a fresh socket via
  `WSASocketW(..., WSA_FLAG_NO_HANDLE_INHERIT)` (Native);
  `DuplicateHandle` requires an open target process handle with
  `PROCESS_DUP_HANDLE`, and adopting a raw handle value sent by an IPC
  peer requires a T2 `unsafe` vouch; handles already bound to IOCP
  cannot be cleanly detached on the sender (decisions 16, 46).
- **Shared buffer views (`HandleSource`):** zero-copy cross-process
  buffers pass as `HandleSource` and are viewed via `MemMap` into
  `KernelOnly` (Native), write+shrink-sealed `ReadOnly` (Native,
  decision 35), or `vm::Vouch` (T2 `unsafe`, decision 45), never as safe
  `CpuAccessible`/`CpuWritable` memory (P1).

### Zero-byte receives on receive streams

A receive that returns zero bytes means different things by socket type.
`submit_recv_stream` reads `SO_TYPE` once, before any backend starts:

- **Message sockets (`SOCK_DGRAM`, `SOCK_RAW`, `SOCK_RDM`):** zero bytes
  are an empty message, delivered as an empty `StreamItem::Recv` (no
  buffer, `buf_id() == None`), and the stream goes on. `io_uring` ends a
  multishot receive on a zero-byte result (observed on Linux 7.3: no
  `IORING_CQE_F_MORE`, no buffer selected), so the engine starts it
  again under the same slot, falling back to single-shot receives where
  it is declined. Each zero-byte result is one event for the caller,
  never a silent re-arm, so a socket that kept reading zero bytes would
  pace with the caller rather than spin the engine. Observed on raw
  sockets only (Linux 7.3): after `shutdown(SHUT_RD)` a connected UDP
  socket's blocking receive returns zero and its non-blocking one
  `EAGAIN`, and a Unix datagram socket returns `EAGAIN`; the engine's
  receive path on a shut-down socket is not exercised by a test.
- **`SOCK_SEQPACKET`:** an empty record and a closed peer both read as
  zero bytes, and nothing tells them apart. Zero bytes end the stream
  (`Completed(0)`), so an empty record ends it too; treating zero as a
  record would never end a stream whose peer closed. No opt-in: the
  other answer loops forever.
- **Byte streams, pipes, anything else, or a type that cannot be
  read:** zero bytes are the end.

Pinned by `recv_stream_delivers_empty_datagrams_and_goes_on`,
`recv_stream_restart_after_empty_datagram_falls_back`,
`recv_stream_cancel_racing_an_empty_datagram_ends_once`,
`recv_stream_seqpacket_ends_at_zero_bytes` and
`zero_read_tells_message_sockets_from_the_rest`.

## Q7: a map refused at the limit may lose its granules

**Behaviour.** `mremap(2)` refuses a move at the limit of mappings
(`vm.max_map_count`) before it unmaps the destination, but its `ENOMEM`
also stands for a failure after. Charon tells the two apart by the name
it gives each reservation's mapping (`PR_SET_VMA_ANON_NAME`, Linux 5.17),
read back from `/proc/self/maps`. A kernel built without
`CONFIG_ANON_VMA_NAME` (as the 7.3.4 kernel this was built on) names
nothing.

**Threatened promise.** P10, and decision 37: a limit is a refusal,
never damage. Without names, a move refused at the limit leaves the
reservation's own mapping in place, indistinguishable from someone
else's, so the granules would be poisoned (`Uncertain`, lost).

**Options.** Refuse `MemMap` where the kernel cannot name (default:
`Unsupported`, at submit, the operation handed back); or map anyway and
accept the loss at the limit (`Quirks::MAP_MAY_LOSE_GRANULES`). No effect
where names work.

**Default and why.** Refused: the default keeps every promise, and a
lost granule is damage the caller cannot undo.

**Pinned by** `maps_need_names_or_q7` (both sides, each primary;
branches on the probe), `reservations_are_named_where_the_kernel_can`,
`tests/limits.rs` (`LimitReached` at the address-space limit, the
limit of descriptors and the data limit on each primary, and the
locked-memory limit on io_uring; the map-count test skips where names or a reachable
`vm.max_map_count` are missing, as on this host) and the proof
`intact_means_every_address_is_ours`.

## Q8: a socket's blocking mode is shared by its duplicates

**Backend:** the readiness primaries, epoll (Linux) and kqueue (macOS,
FreeBSD, DragonFly). io_uring, completion ports and the pool leave every
mode as found.

**What the system does.** `O_NONBLOCK` belongs to the open file
description, not to the descriptor: every duplicate (`dup`,
`try_clone`, one inherited across `fork`) sees the same mode, and
changing it through one changes it for all. epoll and kqueue refuse
`accept` and `connect` on a blocking socket (they would block the
engine's thread), so registering a blocking socket with a readiness
primary sets `O_NONBLOCK` (decision 38).

**What it threatens.** That registration does not change what the
caller holds: a duplicate the caller kept is non-blocking while the
socket is registered, so a blocking `read` on it returns `WouldBlock`
instead. And two registrations of one socket (duplicates registered in
one engine, or in two engines) share the mode: the first to let go
would make the socket blocking under the other, whose `Accept` and
`Connect` would then be refused, and one already in flight would block
the engine's thread inside `accept` should another acceptor take the
connection first.

**What charon does.** Registration records whether it set the mode, and
`unregister`, or the end of the scope, restores it (ruled "Restore",
journal `COMPLETION-ENGINE:0104`). The `ProcessControlBlock` counts,
per socket, the registrations that need the change, in every engine on
the block; the mode is restored only when the last of them lets go
(ruled: "not restoring while another reg exists", journal
`COMPLETION-ENGINE:0108`). An `Accept` or `Connect` in flight on a
readiness primary counts like a registration, from submit until it
ends, however it ends. A registration detached for another engine
(decision 46) keeps its count in the parcel until adopted, when it
becomes the receiving registration's whatever that engine's primary
(a socket moved from epoll to io_uring stays non-blocking until it is
unregistered there), or until the parcel is dropped. A socket that was non-blocking already, by
nobody's registration, is never cleared. Pipes and terminals are never
changed: a terminal shared with the shell must not turn non-blocking.
There is no flag: no alternative keeps `Accept` and `Connect` working
on a readiness primary.

Not covered: engines on different `ProcessControlBlock`s (which the
block's documentation already rules out) and duplicates in another
process (after `fork`, or passed to another process via `SendHandles` /
`SCM_RIGHTS`, which shares the open file description's `O_NONBLOCK` flag
with that peer), which cannot see the count. A socket is
identified by the device and inode `fstat` reports. Linux gives each
socket its own `sockfs` inode across all `socket(2)` families (pinned by
the test below for IP and Unix sockets; *unverified* by test for the
remaining Linux families); DragonFly numbers each socket in `soalloc`
(`so_inum`, read from its source). FreeBSD's `fstat` reports device and
inode 0 for every socket (`soo_stat` zeroes the record), so there the
key is the address of the socket's protocol control block, which
`fcntl(F_KINFO)` reports as `kf_sock_pcb`. Where `F_KINFO` is missing
(`EINVAL`) or refused (`ECAPMODE`, in Capsicum's capability mode),
registering a blocking socket on kqueue fails; an `Accept` or `Connect`
on a socket the caller made non-blocking still runs (ruled: keep, no
fallback, journal `COMPLETION-ENGINE:0117`). macOS also reports 0 for
internet sockets (XNU's `soo_stat` zeroes the record; only unix-domain
sockets get an inode, in `uipc_sense`), so there the key is the socket's
handle, `soi_so`, which `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)` reports
(XNU's `struct socket_fdinfo`, which `libc` does not describe, mirrored
by hand). XNU fills it with `VM_KERNEL_ADDRHASH`: the first 64 bits of a
SHA-256 of the socket's address under a salt fixed at boot. A socket
keeps it while open; two open sockets share one only by a hash
collision, about `n² / 2⁶⁵` among `n` sockets, which no test can rule
out. Where a sandbox refuses process information (`EPERM`), registering
a blocking socket fails, as on FreeBSD. Apple's other systems (iOS and
the rest) have no `proc_pidfdinfo` in `libc`: there registering a
blocking socket on kqueue is `Unsupported`. Native macOS and FreeBSD
tests check that duplicates share a key and that distinct IPv4 and
Unix-domain sockets have different keys. Keys for other families remain
unverified (including
`AF_ROUTE`, `AF_BLUETOOTH`, `AF_VSOCK`, `AF_SYSTEM` and `AF_NDRV`): if
two open sockets share a key, one's mode can stay non-blocking after its
last registration, or be cleared while the other is registered.

**Pinned by** `registration_sets_and_restores_the_blocking_mode` (set
on epoll and kqueue on macOS and FreeBSD, left on io_uring and the pool; restored by `unregister` and
by the scope's end; a mode it did not set stays),
`a_shared_socket_keeps_its_mode_until_the_last_registration_goes`
(duplicates in one engine in both orders, two engines with the inner
one's scope ending first, an already non-blocking socket; controls:
restoring on every unregistration, and not counting a registration that
found the mode set, each fail it) and
`socket_keys_name_the_open_file_description`,
`detached_descriptors_move_between_engines` (every pair of primaries,
across threads), `a_refused_adoption_hands_the_parcel_back` and
`an_unadopted_parcel_restores_the_mode_and_closes` (controls: undoing
the mode at detach, and not undoing it in the parcel's drop, each fail
them),
`an_accept_in_flight_keeps_its_socket_non_blocking` (a borrowed accept
keeps the mode past `unregister` on epoll and kqueue, and its end restores it;
controls: not counting the accept, and not releasing it, each fail it),
with the Kani proof
`join_and_leave_count` and unit tests of the count under Miri.
**Not pinned:** the connect operation's mode hold, beyond the shared
count tested above. The `kinfo_file` mirror's size is checked against
`libc` and its offset against the FreeBSD header. The `socket_fdinfo`
mirror's size and offset are checked against XNU's header, with
`vinfo_stat` from `libc`.

### Direct I/O: Apple `F_NOCACHE`, mode probing, and filesystem support

- On Apple, `F_NOCACHE` sets the open file description’s `FNOCACHE` bit,
  visible through `F_GETFL`. Charon reads it when registering or borrowing
  a descriptor and probes alignment for direct storage. Duplicates share
  the mode. Independent opens of the same inode retain their own mode.
  The macOS test `direct_mode_follows_the_open_file_description` checks
  all three descriptors as the flag is set and cleared.
  [XNU fcntl implementation](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_descrip.c),
  [XNU file status flags](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/fcntl.h).
- On Linux, packet-mode pipes created with `pipe2(O_DIRECT)` also carry
  `OFlags::DIRECT` in `F_GETFL`; `probe_direct` checks `fstat` for
  `RegularFile | BlockDevice` so pipes never masquerade as direct storage.
  Older Linux `tmpfs` instances reject `O_DIRECT` at `openat` with `EINVAL`
  (`ErrorKind::InvalidInput`, returning `KernelPath` intact), while newer
  kernels (observed on Linux 7.3) permit `O_DIRECT` on `tmpfs` and populate
  `STATX_DIOALIGN`.
- Mode exclusivity (P10): `ReadDirect` / `WriteDirect` reject non-direct
  descriptors with `InvalidInput` (never silently falling back to
  `RWF_DONTCACHE` or cached I/O), and registered direct descriptors reject
  cached `Read`, `Write`, `Transfer`, and cached seekable graph transfers
  with `InvalidInput` so callers cannot bypass `DirectAlign` validation.
