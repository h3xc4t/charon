# Scoped offload

Planned: a caller's blocking closures on pool workers. Names here are provisional.

## Forms

Both use the same workers and opt-ins. `scoped_offload` is built first: it brings its own
lifetimes and leaves the signature of `Engine::scope` as it is.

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

| Place | Enabled by | Scope of the setting |
|---|---|---|
| Local: the engine's own workers | A quirk in `Config` | One engine |
| Shared: the process's workers | `ProcessControlBlock` | Every engine on the block |
| Rayon: its global pool, with the `rayon` feature | `ProcessControlBlock` | Every engine on the block |
| Elastic: threads started on demand | `ProcessControlBlock`, with a limit and an idle time | Every engine on the block |

Each setting is its own T1 opt-in and all are off by default. One engine's closures can
delay every engine that shares the workers, so an engine enables only its own by itself.

Every call takes `OffloadPlaces`, a `bitflags` struct with one flag per place: `LOCAL`,
`SHARED`, `RAYON` and `ELASTIC`. It is a required argument without a default, so the caller
always decides where a closure can run:

- A closure runs only in a place whose flag is set.
- A flag for a place that is not enabled is `Unsupported`, never ignored.
- An empty set is `InvalidInput`.

`RAYON` suits closures that compute. One that waits holds a thread that the program's other
rayon work needs, and rayon does not replace it.

Among the flagged places the order is fixed. charon's own bounded work keeps the opposite
order, shared workers first.

1. An idle local worker.
2. An idle shared worker. Closures may use all but one, so charon's own work always has a
   worker. With one shared worker, closures never use it.
3. Rayon. It does not report idle threads, so charon counts its own
   closures there and leaves one thread free. A pool of one thread takes none.
4. A new elastic thread, below the limit.
5. The local queue, if `LOCAL` is set.

If none applies, the call is `Busy`. Every refusal returns the closure. The local queue has
room for a job per slot and never fills, so step 2 needs a count of idle workers.

Elastic threads run only closures. One exits after the idle time, and dropping the block
joins the rest. The proposed default idle time is 10 seconds, and the rustdoc states it.

## Open work

- [ ] Erase the closure's lifetime for workers that outlive the borrow. This is sound only
  if the scope joins the closure on every path, including unwinding and a failed drain.
  Test it under Miri.
- [ ] Settle the lifetime that `offload` needs on `Engine::scope`.
- [ ] Decide how the untyped `Offload` operation returns a typed output, and whether linked
  chains and graphs accept it.
- [ ] Add the `async fn` form of `offload` to the task adapters. Test a dropped future with
  the closure queued and running.
- [ ] Model the idle count, and an elastic worker that times out while a job arrives, with
  loom.
- [ ] Submit to Rayon through its scoped fork and join only, so that both forms join there.
  Compare the count of charon's closures with the load that `CpuBound` operations add.
- [ ] Decide whether a caller's own `rayon::ThreadPool` can be a place.
- [ ] Decide whether closures may take every local worker. They would then delay name
  lookups, raw controls and `POOL_MAY_WAIT` work.
- [ ] Test every combination of flags with each opt-in on and off, cancellation, panic,
  exhaustion, failed thread creation, idle exit and teardown on every primary.
- [ ] Add the opt-ins to the [quirks catalogue](../quirks.md) and the routing order to the
  [architecture](../architecture.md), then remove this plan.
