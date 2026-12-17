# Language APIs and bindings

This is the final roadmap phase. Keep the planning PR in draft until the
preceding work is complete. Start implementation once the work tracked by
[the backend and engine roadmap](https://github.com/h3xc4t/charon/pull/41)
has landed, [native kernel verification](https://github.com/h3xc4t/charon/pull/42)
is green, and any other preceding roadmap work is complete. A merged plan
alone does not satisfy this gate. Rebase onto `main` at that point and confirm
the API and target matrix against the shipped code.

## 1. Establish the C API and ABI

Build a separate FFI library over the shipped Rust API. Treat the versioned C
header and exported symbols as the shared contract. Keep Rust layouts and
generic types private. Define the calling convention, symbol visibility,
record sizes and alignment, and version negotiation before publishing. Use
fixed-width integers for ABI tags and status codes, validate caller-supplied
tags and lengths, and test how old clients behave with a newer library.

Start with engine setup and teardown, capability queries, a bounded set of
representative operations such as file read and write, and completion retrieval
and cancellation. Specify the ownership, validity and thread rules of every
opaque handle. Keep each engine on its owning thread. Preserve the distinction
between immediate rejection and terminal outcomes, including partial effects,
normalized errors and raw OS codes. Prevent Rust unwinding across the ABI.
Use the [engine contract](../architecture.md#contract) and
[backend coverage](../coverage.md) to decide which operations to expose next.

Use native-owned buffers for the first asynchronous operations. Copy input
from foreign memory during the call and expose output only after terminal
completion. A cancel request or dropped wrapper leaves in-flight storage
owned by the engine. Define how close drains and releases resources on the
owner thread, including how a caller retries or finishes close if draining
cannot complete immediately. Keep callbacks, borrowed zero-copy buffers and
unsafe opt-ins out of the initial ABI until each has its own lifetime and
safety contract.

## 2. Build idiomatic bindings over the C ABI

Start each binding with the same operations and completion semantics. Keep
blocking waits off runtime scheduler threads. Route async cancellation to the
engine and retain native state until its terminal completion, even when the
language task has already stopped waiting. Use the shipped engine readiness
interface where available. Otherwise, drive the engine on a dedicated owner
thread and deliver completions through the language's scheduler.

| API | Proposed interop and distribution | First checks |
|---|---|---|
| C | Public header and native library, with link and installation instructions | Compile, link and run a standalone C client against the installed artifacts |
| Java and Kotlin/JVM | Java Foreign Function & Memory API, shared JVM artifact, Kotlin coroutine wrapper where async is exposed | Run Java and Kotlin clients separately. Check arena lifetime, explicit close and coroutine cancellation. [FFM](https://docs.oracle.com/en/java/javase/25/core/foreign-function-and-memory-api.html), [Kotlin Java interop](https://kotlinlang.org/docs/java-interop.html) |
| Go | cgo package in a Go module with documented native library installation | Keep pending memory in native allocations. Test context cancellation and verify that the native side retains no Go pointer. [cgo](https://pkg.go.dev/cmd/cgo) |
| Python | Evaluate a thin FFI wrapper or CPython extension. Produce wheels for verified platform and runtime combinations | Install in a clean environment. Check explicit close, asyncio cancellation and runtime-thread handoff. Use `abi3` only if the extension meets the Limited API requirements. [CPython ABI](https://docs.python.org/3/c-api/stable.html), [wheel tags](https://packaging.python.org/en/latest/specifications/platform-compatibility-tags/) |
| C#/.NET | Source-generated `LibraryImport`, `SafeHandle` for native handle lifetime and a NuGet package with platform-specific assets | Verify `Dispose` and `CancellationToken` races. Route engine teardown to its owner thread, including if a `SafeHandle` release starts elsewhere. [.NET native interop](https://learn.microsoft.com/en-us/dotnet/standard/native-interop/best-practices) |
| Swift | Import the C header as a Clang module in a Swift Package Manager package and wrap it in Swift | Build a package consumer and check task cancellation, buffer lifetime and close. Swift tasks can move between threads, so engine calls must stay on the native owner thread. [Swift Package Manager](https://www.swift.org/documentation/package-manager/) |

Choose minimum runtime versions and supported OS/architecture pairs after
the native verification phase. Publish that matrix per binding. A working C
library is a prerequisite for a binding on a target. Each language runtime,
toolchain and distribution format must also work there. Treat Android and
Kotlin/Native, iOS, and additional Apple platforms as separate targets that
require their own backend and packaging verification.

## 3. Verify the ABI, runtime behavior and artifacts

- [ ] Review the C ownership, thread, error and version contracts against the
  shipped engine. Check exported symbols, record layouts, and a client built
  against the previous header once a baseline exists.
- [ ] Run the same key lifecycle cases through C and every binding. Cover
  success, rejection with ownership intact, unsupported capabilities, stale
  handles, capacity exhaustion, cancel/complete races, partial outcomes where
  supported, and shutdown with work in flight. Exercise wrong-thread calls at
  the C boundary and dropping an async result in each managed wrapper.
- [ ] Build, install and run an external smoke client on every advertised
  OS/architecture/runtime combination. Record the kernel, backend, toolchain
  and tested commit. Use native results for a platform support claim.
- [ ] Document package locations, native library discovery, supported
  operations and explicit close in each language. Keep ABI and package
  compatibility checks alongside the existing [release process](../releasing.md).
