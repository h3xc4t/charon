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

## Where a closure runs

Each step is tried in order at submission. charon's own bounded work keeps the opposite
order, shared workers first.

| Step | Workers | Condition |
|---|---|---|
| 1 | Engine-local | One is idle |
| 2 | Shared by the process | No local worker is idle, a shared one is, and the process allows it |
| 3 | Elastic | Neither is idle, the process allows it and the limit is not reached |
| 4 | Engine-local queue | The engine has local workers |

If no step applies, the submit is `Busy` and returns the closure. The local queue has room
for a job per slot and never fills, so step 2 needs a count of idle workers.

## Separate opt-ins

One engine's closures can delay every engine that shares the workers. The engine's quirk
therefore covers its own workers only. `ProcessControlBlock` holds two further T1 opt-ins:

- **Shared workers:** closures may use all but one, so charon's own work always has a
  worker. With one shared worker, closures never use it.
- **Elastic workers:** the caller sets the largest number and the idle time after which a
  thread exits. The proposed default idle time is 10 seconds. The rustdoc states the
  default. Elastic workers run only closures, and dropping the block joins them.

## Open work

- [ ] Erase the closure's lifetime for workers that outlive the borrow. This is sound only
  if the scope joins the closure on every path, including unwinding and a failed drain.
  Test it under Miri.
- [ ] Settle the lifetime that `offload` needs on `Engine::scope`.
- [ ] Add the `async fn` form of `offload` to the task adapters. Test a dropped future with
  the closure queued and running.
- [ ] Model the idle count, and an elastic worker that times out while a job arrives, with
  loom.
- [ ] Decide whether closures may take every local worker. They would then delay name
  lookups, raw controls and `POOL_MAY_WAIT` work.
- [ ] Test each step with its opt-in on and off, cancellation, panic, exhaustion, failed
  thread creation, idle exit and teardown on every primary.
- [ ] Add the opt-ins to the [quirks catalogue](../quirks.md) and the routing order to the
  [architecture](../architecture.md), then remove this plan.
