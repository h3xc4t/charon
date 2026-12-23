# Scoped offload

`Engine::scoped_offload` runs a caller's blocking closures on rayon's threads or the engine's
own workers ([architecture](../architecture.md), [opt-ins](../quirks.md)). Planned: the
asynchronous `offload`. Names of planned items are provisional.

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

`offload` takes the same `OffloadPlaces`, needs the same opt-ins and follows the same order
as `scoped_offload`. Shared workers stay closed to both: they run only work that charon
itself bounds.

## Open work

- [ ] Settle the lifetime that `offload` needs on `Engine::scope`.
- [ ] Decide how the untyped `Offload` operation returns a typed output, and whether linked
  chains and graphs accept it.
- [ ] Add the `async fn` form of `offload` to the task adapters. Test a dropped future with
  the closure queued and running.
- [ ] Compare the count of closures on rayon's threads with the load that `CpuBound`
  operations add.
- [ ] Decide whether a caller's own `rayon::ThreadPool` can be a place.
- [ ] Test every combination of flags with each opt-in on and off, cancellation, panic,
  exhaustion and teardown on every primary.
- [ ] Add the opt-ins to the [quirks catalogue](../quirks.md) and the routing order to the
  [architecture](../architecture.md), then remove this plan.
