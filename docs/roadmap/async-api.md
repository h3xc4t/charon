# Asynchronous Rust API

`task::EngineThread` and its `Handle` serve the tasks of any executor. `task::fs`, `net`, `process`
and `time` have typed objects on the handle, and `task::io::Buffered` has the traits of `futures-io`
and Tokio. `task::drive_on_tokio` and `task::drive_on_async_io` run the engine in a task instead of a
thread, with the same handle ([layers](../architecture.md#layers-and-verification)). `task::Driver`
has futures that stay on the thread of the engine, and `Readiness::run` drives one local future
inside another executor.

## The constraint

`Driver<'e, 'env, S>` borrows an engine, so a future that holds one is not `'static`. The compiler
refuses such a future in `tokio::task::spawn_local` (Tokio 1), `compio_runtime::spawn` (0.12) and
`monoio::spawn` (0.2), which all require `'static`. `async_executor::LocalExecutor<'a>` of smol
takes it. Types on `Driver` alone would therefore work only within the one future given to
`Readiness::run`.

## Open

The API works in the four runtimes below. The types leave out:

- **Windows:** `process::pipe`, whose anonymous pipes are not overlapped. An overlapped pipe needs a
  name, and most programs cannot use one as a standard stream. A `PipeReader` or `PipeWriter` takes
  the overlapped ends of a child that `std` started. `UnixStream::pair` and `from_std` need Unix.
- **Unix-domain datagrams:** `UnixDatagram` takes connected sockets and uses `Send` and `Recv`. It names
  no sender and does not tell whether a datagram was cut. `RecvMsg` could tell both, but
  [refuses these sockets](../sockets.md), since a peer could send descriptors along.

Multishot accept and receive behind `Incoming` and `Chunks` are not planned. On Linux 7.3 x86_64 with
io_uring, sending 64 bytes over loopback TCP and receiving them in the engine took 5.9 to 7.0 µs with
single receives and 4.7 to 6.1 µs with a multishot stream. Connecting and accepting took 15 µs with
both. A `Handle` would also have to copy each item out of the buffers of the engine.

The buffer traits of compio and monoio are not planned. They let the caller choose the type of the
buffer, and an engine takes only its own (`IoBuf`), so an implementation would copy as `Buffered`
does. Tasks of both runtimes use the methods that take an `IoBuf`.

## Runtimes

`tests/runtimes` spawns a task on each runtime that waits for operations of an `EngineThread`, so that
only a wakeup from another thread can end its wait, and uses the traits from Tokio and smol. It is a
package of its own, so that the published crate gets no dependency on a runtime it has no code for.

| Runtime | Systems | `EngineThread` | Engine in a task | `Readiness::run` |
| --- | --- | --- | --- | --- |
| Tokio | All | Tested with several workers and on one thread | `drive_on_tokio`, tested with both | Tested on one thread |
| smol, async-io | All | Tested in a spawned task | `drive_on_async_io`, tested with a `LocalExecutor` | Tested with `async_io::block_on`, not in a smol executor |
| compio | Linux, Windows, macOS | Tested in a spawned task | No | Not tested |
| monoio | Linux, macOS | Tested in a spawned task. Needs its feature `sync`, without which no other thread can wake it | No | Not tested |
| glommio | Linux | Not tested. Version 0.9.0 of March 2024 does not compile with current kernel headers | No | Not tested |
