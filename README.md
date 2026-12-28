# charon

[![CI](https://github.com/h3xc4t/charon/actions/workflows/ci.yml/badge.svg)](https://github.com/h3xc4t/charon/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![MSRV 1.100](https://img.shields.io/badge/rustc-1.100+-orange.svg)](#minimum-supported-rust-version)

Charon carries buffers across the boundary between user code and the kernel.

It is a completion-based (proactor) syscall router. You describe an
operation as a value of a flat enum, submit it to an engine, and get back a
completion. Buffer ownership is tracked in the type system: code cannot
touch, free or reuse memory that the kernel or a worker thread is still
using.

> **Status: early.** Before 1.0, a minor version may break the API. The
> crate is [`charon-io`](https://crates.io/crates/charon-io), and the library
> is imported as `charon`. The [language bindings](#language-bindings) are
> provisional.

## Why completions

A readiness API (`epoll`, `kqueue`) only tells you when a call would not
block, and you still have to make the call. Regular files always report
ready. So runtimes built on readiness APIs need a thread pool for disk and
path work. They also cannot do zero-copy I/O, because the caller keeps the
buffer.

Charon is completion-based on every platform. The caller hands over an
operation *together with its buffer*, and later receives a completion with
the outcome and the buffer. Interfaces that are completion-based already map
straight onto this. Readiness interfaces and blocking calls are adapted to
the same contract inside the engine.

## Backends

The engine sends each operation to the best backend the process has.
Missing backends are skipped without an error.

| Platform | Primary | Also |
|---|---|---|
| Linux | io_uring, or epoll when io_uring is refused | `LinuxLibaio` (`O_DIRECT` files), blocking pool, `CpuBound` (`rayon`), `Inline` for proven never-blocking work |
| macOS, FreeBSD, NetBSD, OpenBSD, DragonFly | kqueue | Kernel AIO for registered files on FreeBSD, macOS 26 and NetBSD (with a claimed signal), blocking pool, `CpuBound` (`rayon`), `Inline` |
| illumos, Solaris | Event ports (non-blocking pipes and terminals, sockets) | Blocking pool, `CpuBound` (`rayon`), `Inline` |
| Redox | Event scheme (nonblocking pipes and connected stream sockets) | Blocking pool, `CpuBound` (`rayon`), `Inline` |
| Windows | I/O completion port | IoRing for registered files, alertable I/O (`WinApc`, opt-in), blocking pool, `CpuBound` (`rayon`), `Inline` |

On Intel Macs, build with `MACOSX_DEPLOYMENT_TARGET=11.0` or later. Rust's
default there is 10.12, whose sockets cannot send without `SIGPIPE`, so charon
refuses to send on them. ARM64 Macs need nothing.

Where `Config::with_backends` does not allow the system's own primary, or
Linux refuses both of its own, `poll` takes its place. On illumos and Solaris
`/dev/poll` comes first. Neither exists on Redox or Windows
([limits](docs/coverage.md#poll2)).

The suite has run natively on Linux, macOS, FreeBSD, NetBSD, OpenBSD,
DragonFly, Windows, illumos and Redox, on each system's primary and with the
pool alone. OpenBSD and DragonFly ran on packaged Rust below the MSRV
([native runs](docs/native-runs.md)). Nothing has been verified on Solaris.

New here? Start with a [quickstart](docs/quickstart/README.md), then read the
[concepts](docs/concepts.md). [Troubleshooting](docs/troubleshooting.md)
explains common errors.

## What it covers

- **Files and directories**, with explicit positions, direct I/O, locks,
  extended attributes and change notification.
- **Sockets**: TCP, UDP and Unix-domain sockets, ancillary messages, typed
  options, passing handles between processes, and many further families
  ([`docs/sockets.md`](docs/sockets.md), [`docs/options.md`](docs/options.md)).
- **Processes and devices**: children, signals, pipes, terminals, serial
  lines and timers.
- **Chains and graphs** of operations, in which one uses the result of another.
- **Offload** of a caller's blocking closures to the engine's workers.

[`docs/coverage.md`](docs/coverage.md) shows, for each operation and backend,
whether it runs natively, needs an opt-in, is planned, or has no mechanism
there. What is left to do is in the [roadmap](docs/roadmap/README.md).

## Example

```rust
use std::os::fd::AsFd;

use charon::buf::{Heap, IoBuf};
use charon::engine::{Config, Engine};
use charon::op::{Done, SyscallOp, TerminalOutcome};
use charon::process::ProcessControlBlock;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The process's state; every engine of the process gets the same one.
    let pcb = ProcessControlBlock::new();
    let path = std::env::temp_dir().join(format!("charon-example-{}", std::process::id()));
    let file = std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(&path)?;
    std::fs::remove_file(path)?;
    Engine::<Heap>::scope(&pcb, &Config::default(), |engine| {
        let mut buf = IoBuf::try_heap(16)?;
        buf.fill_from(b"obol");
        let op = SyscallOp::Write { target: file.as_fd().into(), buf, offset: Some(0) };
        let ticket = engine.submit(op).map_err(|rejected| rejected.error)?;

        let completion = engine.wait()?.expect("one operation is in flight");
        assert_eq!(completion.cookie, ticket.cookie());
        assert_eq!(completion.outcome, TerminalOutcome::Completed(4));

        // The buffer comes back, ready to be reused.
        let Done::Write(buf) = completion.done else { unreachable!() };
        let op = SyscallOp::Read { target: file.as_fd().into(), buf: buf.reset(), offset: Some(0) };
        let _ticket = engine.submit(op).map_err(|rejected| rejected.error)?;
        let Done::Read(buf) = engine.wait()?.expect("in flight").done else { unreachable!() };
        assert_eq!(buf.as_slice(), b"obol");
        Ok::<_, charon::error::Error>(())
    })??;
    Ok(())
}
```

## Async

`charon::task` has futures over the same engine. An `EngineThread` runs an
engine on a thread of its own, and the futures of its `Handle` are `Send` and
`'static`, so any executor can spawn them. Tests cover Tokio, smol, compio and
monoio. `task::fs`, `task::net`, `task::process` and `task::time` have files,
sockets, pipes, children and timers.

```rust
use std::path::Path;

use charon::buf::IoBuf;
use charon::engine::Config;
use charon::process::ProcessControlBlock;
use charon::task::fs::File;
use charon::task::{EngineThread, Handle};

static PCB: ProcessControlBlock = ProcessControlBlock::new();

// Spawn this on the executor you have.
async fn print_start(handle: Handle) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let file = File::open(&handle, Path::new("/etc/hosts")).await?;
    let (count, buf) = file.read_at(IoBuf::try_heap(4096)?, 0).await?;
    println!("{count} bytes: {:?}", buf.as_slice());
    Ok(())
}

fn main() -> Result<(), charon::error::Error> {
    // Dropping the thread ends the engine, so keep it while tasks run.
    let engine = EngineThread::start(&PCB, &Config::default())?;
    let _task = print_start(engine.handle());
    Ok(())
}
```

On Unix, `task::drive_on_tokio` and `task::drive_on_async_io` run the engine in
a task of the executor instead of a thread. `task::Driver` has futures that stay
on the engine's own thread. What each runtime supports is in the
[async API notes](docs/roadmap/async-api.md).

## Cargo features

All are off by default.

| Feature | Adds |
|---|---|
| `tokio` | `task::drive_on_tokio`, and Tokio's `AsyncRead` and `AsyncWrite` through `task::io::Buffered` |
| `async-io` | `task::drive_on_async_io`, for smol |
| `futures` | `Stream` of `futures-core`, and the traits of `futures-io` |
| `rayon` | The `CpuBound` backend: large copies and crypto work on rayon's threads |
| `crypto` | AEAD, hashes, MACs, key derivation, signatures, key exchange, HPKE, and software TLS 1.3 records beside kernel TLS on Linux and FreeBSD |
| `compression` | Zstandard, LZ4, Deflate and Brotli on buffers |
| `checksum` | CRC-32, CRC-32C, Adler-32 and xxHash on buffers |
| `quic` | QUIC over UDP, local sockets and many other carriers, on Linux, macOS, Windows, FreeBSD, NetBSD, OpenBSD and Redox ([`docs/quic.md`](docs/quic.md)). Building it needs a C toolchain |
| `rdma` | RDMA messages, datagrams and remote memory access through `libibverbs`, on 64-bit Linux |

## Language bindings

The [quickstarts](docs/quickstart/README.md) have a first program for each language.
There are bindings for [C](bindings/c/README.md), [C++](bindings/cpp/README.md),
[C#](bindings/csharp/README.md), [Go](bindings/go/README.md),
[Java](bindings/java/README.md), [Kotlin](bindings/kotlin/README.md),
[Node](bindings/node/README.md), [Python](bindings/python/README.md),
[Ruby](bindings/ruby/README.md), [Swift](bindings/swift/README.md) and
[Zig](bindings/zig/README.md). They are provisional. The
[quickstarts](docs/quickstart/README.md) tell how to install each. `quic` is
available from Rust only.
[Language APIs and bindings](docs/roadmap/language-bindings.md) tells what each covers.

## Design in brief

- **An explicit state machine.** Nothing happens unless the caller calls
  `submit`, `cancel`, `reap` or `wait`. Completions are values the caller
  pulls out. The engine owns in-flight buffers. Drive it directly or through
  [`charon::task`](#async).
- **Typestates.** A buffer's type says who may touch it: the caller before
  submission, only the engine while the operation is in flight. A `Ticket`
  is the caller's proof that an operation was accepted.
- **Rejection is not failure.** An operation the engine does not accept
  comes back intact in `Rejected`. An accepted operation always ends in
  exactly one completion, which says whether it completed, was cancelled or
  failed, and what effect it had.
- **Bounded and preallocated.** The engine's capacity is fixed in
  `Engine::scope`, and a full engine returns `Busy`. Nothing is queued
  without bound.
- **Quirks are the caller's choice.** Kernel behaviour that would break a
  promise is refused by default. Each alternative is an opt-in that names
  the promise it gives up ([`docs/quirks.md`](docs/quirks.md)).

The full design, its invariants and its open questions are in
[`docs/architecture.md`](docs/architecture.md).

## Verification

Besides unit, documentation and `compile_fail` tests, run in debug and
release builds:

- [Miri](https://github.com/rust-lang/miri) runs every test that makes no
  system call.
- [Kani](https://github.com/model-checking/kani) proves the bookkeeping
  (cookies, slot tables, slab offsets, the operation-graph rewriter) for
  every input within stated bounds ([`docs/verification.md`](docs/verification.md)).
  The proofs run on development machines, not in CI.
- [loom](https://github.com/tokio-rs/loom) model-checks the lock-free
  console signal state (`console::model`), the pool's worker count
  (`crew::model`), secondary wakeup state (`secondary::model`) and shared packet queues (`shared_queue::model`).

## Minimum supported Rust version

Rust **1.100**. The crate uses language and library features up to that
version. Until 1.0, raising the minimum is a minor-version change and is
noted in the [changelog](CHANGELOG.md).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or
  <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or
  <https://opensource.org/licenses/MIT>)

at your option.

Only the separate crate in [`xdp-timestamps`](xdp-timestamps/README.md) is under the GPL,
version 2 or later. charon does not depend on it.

### Contribution

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately, as
[SECURITY.md](SECURITY.md) describes.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
