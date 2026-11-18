# Coverage

What charon does with each operation on each backend, with no opt-in and
with the worst opt-in the cell offers. The policy is `AGENTS.md` §18; the
opt-ins are listed one by one in `docs/quirks.md`, "Opt-ins". The table
below is generated from `charon::coverage` (`src/coverage.rs`), and the
test `the_matrix_in_the_docs_is_current` fails until this file matches it;
on failure it prints the text to paste between the markers.

## Reading a cell

The first mark is the route without an opt-in:

| Mark | Meaning |
|---|---|
| `N` | Native: a driver runs it and keeps the whole contract, for the targets it accepts (it may decline others to the next backend) |
| `P` | Planned: the backend has a mechanism; charon has not built it. Submitting it there is `Unsupported` |
| `–` | Absent: no route keeps the contract, because the backend has no mechanism or only an opt-in reaches one |

An opt-in tier may follow: `T1` to `T4`, the worst tier among the cell's
opt-ins, with `?` while that opt-in is planned rather than built. For
example, `N T2?` on `MemAdvise` is a native route whose planned `DontNeed`
opt-ins are T2, and `– T1?` on `Recv` for the pool is a route that only a
planned T1 opt-in will open.

Each column is the backend as built for the system named. Only the Linux
columns run in tests; the kqueue and IOCP columns, and the pool on other
systems, are type-checked, not executed. `Engine::supports` answers from
the same table (io_uring also asks its probe, so an old kernel shows less).

Opt-ins that are not tied to one operation (a ring larger than the kernel
allows, clamped) are in `docs/quirks.md` only.

## Matrix

<!-- matrix:begin -->
| Operation | Inline | io_uring | epoll | pool (Linux) | kqueue (Apple) | kqueue (BSD) | pool (Apple, BSD) | IOCP | pool (Windows) |
|---|---|---|---|---|---|---|---|---|---|
| `Read` | N | N | N | N T1? | N | N | N T1? | N | N T1? |
| `Write` | N | N | N | N T1? | N | N | N T1? | N | N T1? |
| `ReadFixed` | – | P | – | P | – | – | P | – | P |
| `WriteFixed` | – | P | – | P | – | – | P | – | P |
| `ReadDirect` | – | P | – | P | – | – | P | P | P |
| `WriteDirect` | – | P | – | P | – | – | P | P | P |
| `FsSync` | – | N | – | N | – | – | N | P | N |
| `Fallocate` | – | N | – | N | – | – | P | – | P |
| `OpenAt` | – | N | – | N | – | – | N | – | P |
| `Close` | – | N | – | N | – | – | N | – | P |
| `Statx` | – | N | – | N | – | – | P | – | P |
| `UnlinkAt` | – | N | – | N | – | – | N | – | P |
| `RenameAt` | – | N | – | N | – | – | N | – | P |
| `MkdirAt` | – | N | – | N | – | – | N | – | P |
| `WatchVnode` | – | P | P | – | P | P | – | P | – |
| `Socket` | – | N | – | N | – | – | N | – | P |
| `Accept` | – | N | N | – T1? | N | N | – T1? | P | – T1? |
| `Connect` | – | N | N | – T1? | N | N | – T1? | P | – T1? |
| `Send` | – | N | N | – T1? | P | N | – T1? | N | – T1? |
| `Recv` | – | N | N | – T1? | N | N | – T1? | N | – T1? |
| `SendZeroCopy` | – | N T1 | – T1? | – T1? | – T1? | – T1? | – T1? | P T1? | – T1? |
| `RecvZeroCopy` | – | P | – | – | – | – | – | – | – |
| `Shutdown` | – | N | – | N | – | – | N | P | P |
| `Splice` | – | N | P | P | – | – | P | – | P |
| `Tee` | – | N | P | P | – | – | P | – | P |
| `CopyFileRange` | – | – | – | N T1? | – | – | P T1? | – | P T1? |
| `MemAdvise` | – | N T2? | – | N T2? | – | – | P T2? | – | P T2? |
| `MsgRing` | – | P | P | – | P | P | – | P | – |
| `Timeout` | N | N | N | – T1? | N | N | – T1? | N | – T1? |
| `LinkTimeout` | – | P | – | – | – | – | – | – | – |
| `SignalWait` | – | P | P | – | P | P | – | P | – |
| `FutexWait` | – | P | – | P | – | – | P | – | P |
| `FutexWake` | – | P | – | P | – | – | P | – | P |
| `AsyncCancel` | – | N | N | N | N | N | N | N | N |
| `ResolveDns` | – | – | – | P | – | – | P | – | P |

Backends without a driver yet (`P` where routing lists them, `–` elsewhere):

- `LinuxLibaio`: `ReadDirect`, `WriteDirect`, `AsyncCancel`
- `WinIoRing`: `Read`, `Write`, `ReadFixed`, `WriteFixed`, `ReadDirect`, `WriteDirect`, `FsSync`, `AsyncCancel`
- `WinRio`: `Send`, `Recv`, `SendZeroCopy`, `RecvZeroCopy`
- `WinApc`: `Read`, `Write`, `ReadDirect`, `WriteDirect`, `Accept`, `Connect`, `Send`, `Recv`
- `WinEventWait`: `Accept`, `Connect`, `Send`, `Recv`
- `DarwinDispatchIo`: `Read`, `Write`, `ReadDirect`, `WriteDirect`
- `DarwinPosixAio`: `Read`, `Write`, `ReadDirect`, `WriteDirect`, `FsSync`, `AsyncCancel`
- `BsdKernelAio`: `Read`, `Write`, `ReadDirect`, `WriteDirect`, `FsSync`, `AsyncCancel`
- `SolarisEventPorts`: `Read`, `Write`, `WatchVnode`, `Accept`, `Connect`, `Send`, `Recv`, `MsgRing`, `Timeout`, `AsyncCancel`
- `SolarisDevPoll`: `Read`, `Write`, `Accept`, `Connect`, `Send`, `Recv`, `AsyncCancel`
- `PosixAio`: `Read`, `Write`, `ReadDirect`, `WriteDirect`, `FsSync`, `AsyncCancel`
- `PosixPoll`: `Read`, `Write`, `Accept`, `Connect`, `Send`, `Recv`, `AsyncCancel`
- `PosixSelect`: `Read`, `Write`, `Accept`, `Connect`, `Send`, `Recv`, `AsyncCancel`
- `PosixSigio`: `Read`, `Write`, `Accept`, `Connect`, `Send`, `Recv`, `AsyncCancel`
<!-- matrix:end -->

## What this does not show

The rows are charon's own operation kinds, so the matrix cannot show an
operation the operating system offers that charon has no kind for. The
inventory against each system's full interface (every `IORING_OP_*`, the
Windows `IoRing`, Registered I/O and completion-port calls, the kqueue
filters), each pinned to the header or SDK version it was taken from, is
the next step.
