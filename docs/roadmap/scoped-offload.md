# Scoped offload

Planned: `scoped_offload` runs a caller's blocking closure on pool workers. Submitting
returns at once and the result arrives as an ordinary completion. Names here are
provisional.

## Contract

- **Tier:** T1. charon cannot bound a caller's closure, so it relaxes P8, as
  `Quirks::POOL_MAY_WAIT` does. Without the opt-in a submit is `Unsupported` and returns
  the closure.
- **Safe interface:** the closure is `Send` and may borrow from outside `Engine::scope`.
  The compiler checks the lifetime.
- **Cancellation:** a queued closure can be withdrawn. A running one cannot be stopped
  and reports its real result.
- **Panic:** caught on the worker and reported as an error.
- **Teardown:** leaving `Engine::scope` waits for running closures. One that waits for its
  own engine deadlocks there, which the documentation must say.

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

- [ ] Settle the lifetime on `Engine::scope`. A job for a shared worker needs its lifetime
  erased, which is sound only if teardown joins the job on every path, including unwinding
  and a failed drain. Test it under Miri.
- [ ] Model the idle count, and an elastic worker that times out while a job arrives, with
  loom.
- [ ] Decide whether closures may take every local worker. They would then delay name
  lookups, raw controls and `POOL_MAY_WAIT` work.
- [ ] Test each step with its opt-in on and off, cancellation, panic, exhaustion, failed
  thread creation, idle exit and teardown on every primary.
- [ ] Add the opt-ins to the [quirks catalogue](../quirks.md) and the routing order to the
  [architecture](../architecture.md), then remove this plan.
