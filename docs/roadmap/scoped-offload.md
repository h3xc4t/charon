# Scoped offload

`Engine::scoped_offload` runs a caller's blocking closures on the engine's own workers
([architecture](../architecture.md), [opt-ins](../quirks.md)). Planned: the asynchronous
`offload`, rayon as a second place for both forms, and an elastic local pool. Names of planned
items are provisional.

## Forms

Both use the same workers and opt-ins.

| Form | May borrow | Result | Waits for running closures |
|---|---|---|---|
| `scoped_offload` | Locals around the call, as in `std::thread::scope` | From each join handle, or when the scope ends | At the end of the call |
| `offload` | Data from outside `Engine::scope` | An ordinary completion, or the output of an `async fn` in the task adapters | At the end of `Engine::scope` |

`scoped_offload` is a synchronous call. The scope never leaves it, so every exit, including
unwinding, joins the closures before a borrow ends. While it waits, the engine keeps
driving its other operations and queues their completions. There is no async form: a
future can be leaked, which would skip the join.

Dropping the future of the async `offload` withdraws a queued closure. A running one goes
on and its result is discarded, so it owns what it uses or borrows it from outside
`Engine::scope`.

## Contract

- **Tier:** T1. charon cannot bound a caller's closure, so it relaxes P8, as
  `Quirks::POOL_MAY_WAIT` does. Without the opt-in a submit is `Unsupported` and returns
  the closure.
- **Safe interface:** the closure is `Send` and the compiler checks its borrows.
- **Cancellation:** a queued closure can be withdrawn. A running one cannot be stopped
  and reports its real result.
- **Panic:** caught on the worker and reported as an error.
- **Deadlock:** a closure that waits for its own engine blocks the join for ever, which the
  documentation must say.

## The `Offload` operation

`offload` has its own kind, `SyscallOpKind::Offload`, in the flat operation table. It takes
an engine slot and a cookie, and submission, cancellation, completion and teardown work as
for any other operation. It runs on two backends: the blocking pool, and `CpuBound` for rayon's
threads. Its [coverage](../coverage.md) cells there are refused without the opt-in
(`R T1`), and every other backend is absent. `Engine::supports` answers from the same table.

`scoped_offload` has no kind. Its closures use the same workers, but the scope collects
their results, so none reaches the completion queue.

## Where a closure runs

The user chooses twice. Configuration enables places, and each call flags the ones it
accepts. charon cannot tell whether a closure waits or computes, so only the caller can
choose well. Threads that already exist come before new ones, to avoid oversubscription.

A pool that engines share through `ProcessControlBlock::with_shared_pool` runs only work that
charon itself bounds, so it is not a place for closures. One engine's closure can therefore
never delay another engine's pool work.

| Place | Enabled by | Scope of the setting |
|---|---|---|
| Rayon: its global pool, with the `rayon` feature | `ProcessControlBlock` | Every engine on the block |
| Local: the engine's own workers | `Quirks::OFFLOAD_MAY_BLOCK` | One engine |

Each setting is its own T1 opt-in and both are off by default. Rayon's pool belongs to the
whole program: a closure there can delay the `CpuBound` work of every engine and the
program's own, so the block enables it, not one engine.

Every call takes `OffloadPlaces`, a `bitflags` struct with one flag per place: `RAYON` and
`LOCAL`. It is a required argument without a default, so the caller always
decides where a closure can run:

- A closure runs only in a place whose flag is set.
- A flag for a place that is not enabled is `Unsupported`, never ignored.
- An empty set is `InvalidInput`.

`RAYON` suits closures that compute. One that waits holds a thread that the program's other
rayon work needs, and rayon does not replace it.

## Order

Threads are taken in this order. No static worker is kept free for either kind of work.

| Step | The engine's bounded work | Its work that may wait without bound | Closures |
|---|---|---|---|
| 1 | An idle shared worker | | Rayon, below its limit |
| 2 | An idle local worker | An idle local worker | An idle local worker |
| 3 | A new elastic thread | A new elastic thread | A new elastic thread |
| 4 | The shared queue, then the local queue | The local queue | The local queue |
| 5 | `Busy` | `Busy` | `Busy` |

`Busy` returns the operation or the closure. A closure skips the places that its flags leave
out. Work that may wait without bound is `POOL_MAY_WAIT`, name lookups and raw controls.

Rayon does not report idle threads, so charon counts its own closures there and leaves one
thread free for the program. A pool of one thread takes none.

The local queue keeps room for a job per slot, so closures cannot fill it for the engine's
work.

## Elastic local pool

A limit above zero in `Config` lets the local pool grow; there is no other switch, and the
default is zero. The pool then has a fixed base, the workers it has today, and an elastic
part with that limit and an idle time.

- The base starts with the engine and stays until its scope ends.
- An elastic thread starts when work arrives, no static worker it may use is idle and the
  limit is not reached. It takes the engine's work and closures alike, so it absorbs a
  spike of either.
- It exits after the idle time. The proposed default is 10 seconds, and the rustdoc states
  it. The end of the engine's scope joins the rest.
- If the system refuses a thread, the work is queued as at the limit.

The threads belong to one engine, so engines do not share a limit.

## Open work

- [ ] Settle the lifetime that `offload` needs on `Engine::scope`.
- [ ] Decide how the untyped `Offload` operation returns a typed output, and whether linked
  chains and graphs accept it.
- [ ] Add the `async fn` form of `offload` to the task adapters. Test a dropped future with
  the closure queued and running.
- [ ] Add the elastic part of the local pool. Model the idle count, and an elastic worker
  that times out while a job arrives, with loom.
- [ ] Submit to Rayon through its scoped fork and join only, so that both forms join there.
  Compare the count of charon's closures with the load that `CpuBound` operations add.
- [ ] Decide whether a caller's own `rayon::ThreadPool` can be a place.
- [ ] Test every combination of flags with each opt-in on and off, cancellation, panic,
  exhaustion, failed thread creation, idle exit and teardown on every primary.
- [ ] Add the opt-ins to the [quirks catalogue](../quirks.md) and the routing order to the
  [architecture](../architecture.md), then remove this plan.
