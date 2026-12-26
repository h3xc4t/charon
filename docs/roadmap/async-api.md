# Asynchronous Rust API

Planned. Nothing here is implemented. What exists is `task::Driver`, whose futures stay on the
thread of the engine, and `Readiness::run`, which drives one local future inside another executor
([layers](../architecture.md#layers-and-verification)).

## The constraint

`Driver<'e, 'env, S>` borrows an engine, so a future that holds one is not `'static`. The compiler
refuses such a future in `tokio::task::spawn_local` (Tokio 1), `compio_runtime::spawn` (0.12) and
`monoio::spawn` (0.2), which all require `'static`. `async_executor::LocalExecutor<'a>` of smol
takes it. Types on `Driver` alone would therefore work only within the one future given to
`Readiness::run`.

## Order

1. **A handle that is `Send`, `Clone` and `'static`.** A thread owns the engine. The handle sends
   it operations with owned buffers and wakes it through `Remote`. The result goes into a cell with
   a waker, so the future suits every executor whose wakers work from another thread. Dropping the
   future asks for cancellation, and the engine keeps the buffer until the terminal completion.
   `bindings/c/src/host.rs` does the same for the other languages.
2. **Types on the handle**: files, TCP, UDP and Unix-domain sockets, pipes, timers and processes.
   Each method takes and returns an owned buffer. Accept and receive streams implement
   `futures_core::Stream`.
3. **Traits of the ecosystem**, each behind its feature: `AsyncRead` and `AsyncWrite` of
   `futures-io` and of Tokio. These borrow the caller's buffer, so the object owns a buffer and the
   operation in flight, and copies. A dropped read must lose no bytes. Check the owned-buffer
   traits of compio and monoio before promising them.
4. **Drivers without a thread between engine and executor**, as an optimization to be measured.
   They wait on the descriptor of the engine with `AsyncFd` of Tokio, `Async` of async-io or their
   like, and race it against the next timer. IOCP, `poll` and the pool have no such descriptor.
   Test the wakeup that is lost when readiness is cleared after the drain.

## Runtimes to test

Each needs a test that a waker used on another thread ends its wait. Keep these tests in a package
of their own, so that the published crate gets no dependency on a runtime it has no code for.

| Runtime | Systems | State |
| --- | --- | --- |
| Tokio | All | `Readiness::run` is tested on a current-thread runtime |
| smol, async-io | All | `Readiness::run` is tested with `async_io::block_on`, not in a smol executor |
| compio | Linux, Windows, macOS | Not tested |
| monoio | Linux, macOS | Not tested. Check which feature lets another thread wake it |
| glommio | Linux | Not tested. Its last release is of March 2024 |
