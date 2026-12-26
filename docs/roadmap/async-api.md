# Asynchronous Rust API

`task::EngineThread` and its `Handle` serve the tasks of any executor. `task::fs`, `net`, `process`
and `time` have typed objects on the handle, and `task::io::Buffered` has the traits of `futures-io`
and Tokio ([layers](../architecture.md#layers-and-verification)). `task::Driver` has futures that
stay on the thread of the engine, and `Readiness::run` drives one local future inside another
executor. The steps below are planned.

## The constraint

`Driver<'e, 'env, S>` borrows an engine, so a future that holds one is not `'static`. The compiler
refuses such a future in `tokio::task::spawn_local` (Tokio 1), `compio_runtime::spawn` (0.12) and
`monoio::spawn` (0.2), which all require `'static`. `async_executor::LocalExecutor<'a>` of smol
takes it. Types on `Driver` alone would therefore work only within the one future given to
`Readiness::run`.

## Open

1. **Drivers without a thread between engine and executor**, as an optimization to be measured.
   They wait on the descriptor of the engine with `AsyncFd` of Tokio, `Async` of async-io or their
   like, and race it against the next timer. IOCP, `poll` and the pool have no such descriptor.
   Test the wakeup that is lost when readiness is cleared after the drain.
2. **Multishot accept and receive** behind `Incoming` and `Chunks`, which repeat single operations.
   Measure first.
3. **What the types leave out.** On Windows: opening files and other operations on paths, which the
   engine takes only below an open directory, anonymous pipes, which are not overlapped, and
   Unix-domain sockets, which no backend binds or connects. Everywhere: Unix-domain datagrams,
   whose `RecvMsg` and `SendMsg` take only UDP.

The buffer traits of compio and monoio are not planned. They let the caller choose the type of the
buffer, and an engine takes only its own (`IoBuf`), so an implementation would copy as `Buffered`
does. Tasks of both runtimes use the methods that take an `IoBuf`.

## Runtimes

`tests/runtimes` spawns a task on each runtime that waits for operations of an `EngineThread`, so that
only a wakeup from another thread can end its wait, and uses the traits from Tokio and smol. It is a
package of its own, so that the published crate gets no dependency on a runtime it has no code for.

| Runtime | Systems | `EngineThread` | `Readiness::run` |
| --- | --- | --- | --- |
| Tokio | All | Tested with several workers and on one thread | Tested on one thread |
| smol, async-io | All | Tested in a spawned task | Tested with `async_io::block_on`, not in a smol executor |
| compio | Linux, Windows, macOS | Tested in a spawned task | Not tested |
| monoio | Linux, macOS | Tested in a spawned task. Needs its feature `sync`, without which no other thread can wake it | Not tested |
| glommio | Linux | Not tested. Version 0.9.0 of March 2024 does not compile with current kernel headers | Not tested |
