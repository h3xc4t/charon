# Language APIs and bindings

The bindings are provisional: their interface may change, and nothing is published. They
become final once the work tracked by
[the backend and engine roadmap](https://github.com/h3xc4t/charon/pull/41) has landed,
[native kernel verification](https://github.com/h3xc4t/charon/pull/42), which needs
hardware, is green, and any other preceding roadmap work is complete. Then confirm the API
and target matrix against the shipped code.

| Language | State |
| --- | --- |
| C | [`bindings/c`](../../bindings/c/README.md): the first step below, the operations on files, paths, sockets, pipes, child processes, signals, serial lines, I2C, named pipes, futexes and reserved memory, chains of them, changes of files, cryptography, compression and checksums, and the streams that accept, receive and read. `inventory.txt` there lists each operation with its C function, or `-` |
| C++ | [`bindings/cpp`](../../bindings/cpp/README.md): the same operations, with coroutines |
| Python | [`bindings/python`](../../bindings/python/README.md): the same operations without offload, blocking and with `asyncio` |
| Go | [`bindings/go`](../../bindings/go/README.md): the same operations without offload, blocking with `context.Context` |
| Swift | [`bindings/swift`](../../bindings/swift/README.md): the same operations without offload, as `async` functions |
| Zig | [`bindings/zig`](../../bindings/zig/README.md): the same operations without offload, through `std.Io` |
| Java | [`bindings/java`](../../bindings/java/README.md): the same operations without offload, as `CompletableFuture`. Needs Java 25 |
| Kotlin | [`bindings/kotlin`](../../bindings/kotlin/README.md): a suspending `await` over the Java binding |
| Node | [`bindings/node`](../../bindings/node/README.md): the same operations without offload, as promises with `AbortSignal` |
| Ruby | [`bindings/ruby`](../../bindings/ruby/README.md): the same operations without offload, blocking and with `Fiber::Scheduler`. No gem yet |
| C# | [`bindings/csharp`](../../bindings/csharp/README.md): the same operations without offload, as tasks with `CancellationToken` |

## 1. Establish the C API and ABI

Build a separate FFI library over the shipped Rust API. Treat the versioned C
header and exported symbols as the shared contract. Keep Rust layouts and
generic types private. Define the calling convention, symbol visibility,
record sizes and alignment, and version negotiation before publishing. Use
fixed-width integers for ABI tags and status codes, validate caller-supplied
tags and lengths, and test how old clients behave with a newer library.

The finished ABI covers the entire inventory: every operation kind, typed option,
socket family, backend control and opt-in of the Rust API, the task adapters and both
forms of [offload](../architecture.md). Build it in steps. Start with engine setup and
teardown, capability queries, file read and write, and completion retrieval and
cancellation. Specify the ownership, validity and thread rules of every
opaque handle. Keep each engine on its owning thread: `charon_c::host` runs it on one of
its own and takes requests from any thread. Preserve the distinction
between immediate rejection and terminal outcomes, including partial effects,
normalized errors and raw OS codes. Prevent Rust unwinding across the ABI.
Use the [engine contract](../architecture.md#contract) and
[backend coverage](../coverage.md) to order the rest.

The settings of an engine have all quirks and backends of the Rust API. The numbers of registered
buffers, reservations, graphs and Registered I/O queues follow with the operations that
need them. `local_workers` stays out, because it has no effect without a shared pool.

Pin completeness by a test: each operation kind, option and opt-in is exposed in the C
header and in every binding, or listed with the reason the language cannot express it.
A new Rust operation then fails the test until the bindings follow. An operation the
target lacks reports `Unsupported`, as in Rust. Opt-ins keep their tier. One that needs
`unsafe` in Rust gets a name that says so in languages without that keyword.

A new socket takes every setup of the Rust API except steering by BPF programs. Those that give
details with each datagram have a record for them: receive coalescing, timestamps, transmit times,
hop limits, traffic classes and destination addresses.

Use native-owned buffers for the first asynchronous operations. Copy input
from foreign memory during the call and expose output only after terminal
completion. A cancel request or dropped wrapper leaves in-flight storage
owned by the engine. Define how close drains and releases resources on the
owner thread, including how a caller retries or finishes close if draining
cannot complete immediately. Callbacks, borrowed zero-copy buffers and unsafe
opt-ins follow the first step, each once it has its own lifetime and safety contract.

## 2. Build idiomatic bindings over the C ABI

Start each binding with the same operations and completion semantics. Keep
blocking waits off runtime scheduler threads. Route async cancellation to the
engine and retain native state until its terminal completion, even when the
language task has already stopped waiting. Use the shipped engine readiness
interface where available. Otherwise, drive the engine on a dedicated owner
thread and deliver completions through the language's scheduler.

Follow the [coding guidelines](../coding_guidelines/README.md) of the binding's language.

Every operation has a synchronous form, and an asynchronous one where the language
supports it.

An operation that calls the program's own code runs it on the threads of the language's
runtime where possible. A binding leaves out an operation that has no sensible form in its
runtime, and `bindings/c/tests/inventory.rs` gives the reason.

### Choice of interop

Use the established Rust crate for each language. Write interop by hand only where no
crate meets the needs below, and record what was missing. A candidate must:

- keep the engine on its owning thread;
- return an unfinished operation's buffers only after its terminal completion;
- map cancellation without freeing native state early;
- run on every advertised target;
- be maintained and pass [`deny.toml`](../../deny.toml).

These are candidates, not decisions. Test each on a file read and a cancellation
before adopting it.

| API | Candidate crate | Asynchronous form | First checks |
|---|---|---|---|
| C | [`cbindgen`](https://crates.io/crates/cbindgen) for the header | Completion queue and readiness handle | Compile, link and run a standalone client against the installed artifacts |
| C++ | A header over the C API, with a CMake package. [`cxx`](https://crates.io/crates/cxx) would publish a C++ ABI, which the [guide](../coding_guidelines/cpp.md#14-public-apis) excludes | C++20 coroutines, resumed by the thread that runs a `Loop` | RAII close, moved-from handles, exceptions stopped at the boundary, destroying a suspended coroutine |
| Zig | `cbindgen` header through Zig's C translation, with a Zig package over it. [`uniffi-bindgen-zig`](https://crates.io/crates/uniffi-bindgen-zig) is new and little used | `std.Io` | Error unions, allocator and buffer ownership, cancellation through `std.Io`. Pin the Zig version |
| Python | [`pyo3`](https://crates.io/crates/pyo3), wheels built with [`maturin`](https://crates.io/crates/maturin) | `asyncio` awaitables, through [`pyo3-async-runtimes`](https://crates.io/crates/pyo3-async-runtimes) if it fits an engine on its own thread | Clean install, explicit close, `asyncio` cancellation, runtime-thread handoff. Use `abi3` only if the extension meets the [Limited API](https://docs.python.org/3/c-api/stable.html) |
| Java | [`jni`](https://crates.io/crates/jni). Compare the [FFM API](https://docs.oracle.com/en/java/javase/25/core/foreign-function-and-memory-api.html) over the C header | `CompletableFuture` | Buffer lifetime, explicit close, thread attachment |
| Kotlin/JVM | The Java artifact, or [`uniffi`](https://crates.io/crates/uniffi) | `suspend` functions | Coroutine cancellation, run separately from Java |
| Swift | `uniffi`. Compare [`swift-bridge`](https://crates.io/crates/swift-bridge) | `async` functions | Task cancellation, buffer lifetime and close. Tasks move between threads, engine calls must not |
| C#/.NET | [`csbindgen`](https://crates.io/crates/csbindgen) or [`interoptopus`](https://crates.io/crates/interoptopus), with `SafeHandle` | `Task` and `ValueTask` | `Dispose` and `CancellationToken` races. Teardown reaches the owner thread even if a release starts elsewhere |
| Node (JavaScript and TypeScript) | [`napi`](https://crates.io/crates/napi), with generated type definitions and prebuilt npm packages | `Promise`, cancelled through `AbortSignal` | Event loop never blocked, `Buffer` lifetime, worker threads, environment teardown with work in flight |
| Ruby | [`magnus`](https://crates.io/crates/magnus) over [`rb-sys`](https://crates.io/crates/rb-sys), as a gem | `Fiber::Scheduler`, so a call suspends its fiber | Global VM lock released around waits, garbage collection of wrappers in flight, clean gem installation |
| Go | No crate chosen. [cgo](https://pkg.go.dev/cmd/cgo) over the C header unless one qualifies | Blocking calls with `context.Context`, which goroutines make concurrent | Context cancellation. The native side keeps no Go pointer |

### Offload

Only C and C++ have `offload`, which runs a function of the program on a charon worker. The
other languages run code on the threads of their own runtime, with `asyncio.to_thread`,
`Task.Run`, an executor and their like, and an engine adds nothing to that.

- Report an exception as the result. Never unwind across the ABI.
- Keep the function and what it uses alive until it returns, even after cancellation.

Both name the places of a function, of which rayon's threads need a library built with the feature
`rayon`. `scoped_offload` is a blocking call. It blocks only its caller, so other threads can use
the engine meanwhile. Only Rust checks its borrows, so C and C++ state the rule in their
documentation.

Choose minimum runtime versions and supported OS/architecture pairs after
the native verification phase. Publish that matrix per binding. A working C
library is a prerequisite for a binding on a target. Each language runtime,
toolchain and distribution format must also work there. Treat Android and
Kotlin/Native, iOS, and additional Apple platforms as separate targets that
require their own backend and packaging verification.

### Library and close

Every binding builds from a checkout. Those over the C header use the shared library of
`cargo build --release` in `bindings/c`, and the others contain charon.

| Binding | How a program finds the library | Close |
| --- | --- | --- |
| C | The linker and loader of the system, from `bindings/c/target/release` | `charon_engine_free` |
| C++ | `find_library` of its CMake package | The destructor of `Engine` |
| Go | cgo links it with a run path. On Windows it must be on `PATH` | `Engine.Close` |
| Swift | `Package.swift` links it with a run path in a checkout. Another package names its directory | `Engine.close`, or the last reference |
| Zig | `build.zig` links it with a run path, from `library-path` if set. On Windows it must be on `PATH` | `Engine.deinit` |
| Java, Kotlin | `-Dcharon.library`, the one in the jar, or `java.library.path` | `Engine.close` |
| C# | The project copies it next to the assemblies | `Dispose` or `DisposeAsync` |
| Python, Node, Ruby | The native module contains it | `Engine.close` |

All tests of every binding but C# run on macOS (ARM64) and Linux (x86-64), and those of C# on Linux.
Those of C and C++ also run on FreeBSD and Windows 11 (both ARM64). This is no list of supported
platforms, which follows the native verification.

## 3. Verify the ABI, runtime behavior and artifacts

- [x] Review the C ownership, thread, error and version contracts against the
  shipped engine. Repeat this for each operation added to the header.
- [ ] Check exported symbols, record layouts, and a client built against the
  previous header once a baseline exists.
- [ ] Run the same key lifecycle cases through C and every binding. Their tests cover
  success, rejection with ownership intact, unsupported capabilities, stale
  handles, capacity exhaustion, cancel/complete races and shutdown with work in flight.
  A failed transfer from a pipe tests the partial outcome: its bytes are reported as lost, or are
  still in the pipe where the system refuses first. Exercise wrong-thread calls at the C boundary
  and dropping an async result in each managed wrapper.
- [x] Check every binding against the inventory test, with no unexplained gap. Repeat this for
  each operation and option added to charon.
- [ ] Build, install and run an external smoke client on every advertised
  OS/architecture/runtime combination. Record the kernel, backend, toolchain
  and tested commit. Use native results for a platform support claim.
- [x] Build a package of each binding, and try it in an empty directory. See
  [packages of the bindings](../releasing.md#packages-of-the-bindings).
- [ ] Upload the packages.
- [ ] Document package locations, native library discovery, supported
  operations and explicit close in each language. Keep ABI and package
  compatibility checks alongside the existing [release process](../releasing.md).
