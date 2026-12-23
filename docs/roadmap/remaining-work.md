# Remaining work

This is the software work that no other plan or pull request holds. Work that needs
hardware or privileges is in the
[native kernel checklist](../native-kernel-verification.md). Remove an entry here in
the patch that ships it.

## Planned coverage

These are the 102 `P` entries of the [coverage matrix](../coverage.md): the backend has
a mechanism and charon has not built it. Submitting one returns `Unsupported`.

| Backend | Entries | Operations |
|---|---:|---|
| Inline (Unix) | 1 | `PipeDisconnect` |
| Inline (Windows) | 4 | `LockFile`, `SerialControl`, `I2cControl`, `FutexWake` |
| Inline (Redox) | 4 | `I2cControl`, `PipeDisconnect`, `FutexWake`, `SetOption` |
| io_uring | 4 | `Bind`, `Listen`, `RecvZeroCopy`, `Pipe` |
| epoll | 2 | `Splice`, `Tee` |
| event ports | 6 | `WatchVnode`, `AcceptMultishot`, `SendMsg`, `RecvMsg`, `RecvMultishot`, `ReadMultishot` |
| event (Redox) | 9 | `Readv`, `Writev`, `Accept`, `AcceptMultishot`, `Connect`, `SendMsg`, `RecvMsg`, `RecvMultishot`, `ReadMultishot` |
| IOCP | 1 | `FsSync` |
| pool (Linux) | 4 | `Splice`, `Tee`, `FutexWait`, `FutexWake` |
| pool (Apple) | 5 | `FileAdvise`, `SyncFileRange`, `I2cControl`, `FutexWait`, `FutexWake` |
| pool (BSD) | 8 | `SyncFileRange`, `GetXattr`, `SetXattr`, `FGetXattr`, `FSetXattr`, `I2cControl`, `FutexWait`, `FutexWake` |
| pool (illumos/Solaris) | 17 | `Fallocate`, `Statx`, `FileAdvise`, `SyncFileRange`, `GetXattr`, `SetXattr`, `FGetXattr`, `FSetXattr`, `I2cControl`, `CopyFileRange`, `MemAdvise`, `VmCommit`, `VmDecommit`, `MemMap`, `MemUnmap`, `FutexWait`, `FutexWake` |
| pool (Windows) | 13 | `SymlinkAt`, `LinkAt`, `FileAdvise`, `SyncFileRange`, `GetXattr`, `SetXattr`, `FGetXattr`, `FSetXattr`, `I2cControl`, `Socket`, `Shutdown`, `FutexWait`, `FutexWake` |
| pool (Redox) | 24 | `Readv`, `Writev`, `ReadDirect`, `WriteDirect`, `ReadvDirect`, `WritevDirect`, `Fallocate`, `Statx`, `FileAdvise`, `SyncFileRange`, `GetXattr`, `SetXattr`, `FGetXattr`, `FSetXattr`, `I2cControl`, `CopyFileRange`, `MemAdvise`, `VmCommit`, `VmDecommit`, `MemMap`, `MemUnmap`, `Spawn`, `FutexWait`, `FutexWake` |

`RecvZeroCopy` on io_uring is [#55](https://github.com/h3xc4t/charon/pull/55).

## Options and engine contracts

- [ ] Tier 2 and tier 3 `SetOption` values, and the option families that the
  [option catalogue](../options.md) lists as planned.
- [ ] io_uring setup flags listed there, each probed by attempt.
- [ ] `RecvHandles` on event ports, behind the planned opt-in in the
  [quirks catalogue](../quirks.md).
- [ ] The planned opt-in for operations that wait on another party on the pool.
- [ ] Connect fields, options set after creation and graph ports that produce
  descriptors ([engine contracts](engine-contracts.md)).
- [ ] `scoped_offload` and `offload`: a caller's blocking closures on the pool, behind T1 opt-ins
  ([scoped offload](scoped-offload.md)).
- [ ] The `HandleBuf` proofs that [verification](../verification.md) lists as planned.

## Sockets and packets

- [ ] Remaining families and sealed type combinations
  ([typed socket families](typed-socket-families.md)).
- [ ] Remaining QUIC message contracts
  ([QUIC datagram transports](quic-datagram-transports.md)).
- [ ] Packet rings: fanout and hardware time stamps.
- [ ] `XdpSocket`: shared frame memory, frames in several buffers and time stamps.
- [ ] `RdmaConnection`: one-sided access, after its memory permissions and remote
  completion are pinned, datagrams, and a QUIC carrier.
- [ ] `SIO_TIMESTAMPING` on Windows.

## Processes

- [ ] Start a child in a cgroup with `CLONE_INTO_CGROUP`.
- [ ] Start a child in a Windows job object.
- [ ] Run the `spawn` test target on Solaris.

## Devices and Redox

- [ ] Windows communication ports (`SetCommState`, `WaitCommEvent`).
- [ ] USB bulk transfers.
- [ ] Redox UDP endpoints and shared memory between processes, and
  [scheme rings](redox-rings.md) once an image serves them.

## Targets

- [ ] The open items for [additional kqueue targets](additional-kqueue-targets.md).

## Language APIs

- [ ] The C ABI and bindings for the entire inventory, with asynchronous forms: C, C++,
  Zig, Python, Java, Kotlin, Swift, C#, Node, Ruby and Go
  ([language APIs and bindings](language-bindings.md)). They start after the native
  sign-off in [#42](https://github.com/h3xc4t/charon/pull/42), which needs hardware, and
  after the other entries here.

## Tests

- [ ] Race conditions behind spurious failures
  ([#154](https://github.com/h3xc4t/charon/issues/154)), among them
  `waiting_pool_locks_a_registered_file_after_the_holder_releases_it`.
