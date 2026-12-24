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

> **Status: pre-release.** The API changes freely until the first release
> on crates.io. The package will be published as `charon-io`; the library
> is imported as `charon`.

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
| Windows | I/O completion port | Blocking pool, `CpuBound` (`rayon`), `Inline` |

The suite runs natively on Linux (io_uring, epoll, native AIO and pool-only),
macOS, FreeBSD, NetBSD, OpenBSD and DragonFly (kqueue and pool-only), Windows
(IOCP and pool-only), illumos (event ports and pool-only), and Redox (event
scheme and pool-only). OpenBSD and
DragonFly ran on packaged Rust below the MSRV ([native runs](docs/native-runs.md)).
[`docs/coverage.md`](docs/coverage.md) shows, for each operation and backend,
whether it runs natively, needs an opt-in, is planned, or has no mechanism
there. Socket operations cover IPv4/IPv6 and Unix-domain stream and datagram
sockets, typed setup and UDP ancillary messages, cross-process handle and
`HandleSource` buffer transfers (`SendHandles`/`RecvHandles`), optional
software AEAD/SHA-2 and Linux/FreeBSD kTLS (`crypto`), and an optional QUIC
adapter (`quic`); remaining OS socket families (`AF_*`) and options are
catalogued in [`docs/sockets.md`](docs/sockets.md) and
[`docs/options.md`](docs/options.md).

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

## Design in brief

- **An explicit state machine.** Nothing happens unless the caller calls
  `submit`, `cancel`, `reap` or `wait`. Completions are values the caller
  pulls out. The engine owns in-flight buffers. Drive it directly or use
  `charon::task` with a local executor through
  [`Driver::readiness`](docs/architecture.md#layers-and-verification).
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

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
