# Remaining work

This is the software work that no other plan or pull request holds. Work that needs
hardware or privileges is in the
[native kernel checklist](../native-kernel-verification.md). Remove an entry here in
the patch that ships it.

## Planned coverage

One entry of the [coverage matrix](../coverage.md) is `P`: the backend has a
mechanism and charon has not built it. Submitting it returns `Unsupported`.

- [ ] `RecvZeroCopy` on io_uring. It needs a network card with header split and flow
  steering ([#161](https://github.com/h3xc4t/charon/issues/161)).

## Options and engine contracts

- [ ] Tier 2 and tier 3 `SetOption` values, and the option families that the
  [option catalogue](../options.md) lists as planned.
- [ ] io_uring setup flags listed there, each probed by attempt.
- [ ] `RecvHandles` on event ports, behind the planned opt-in in the
  [quirks catalogue](../quirks.md).
- [ ] `SerialDrain` on Windows with `FlushFileBuffers`. It needs a serial line.
- [ ] Modem-line waits on the pool, behind `Quirks::POOL_MAY_WAIT`. They need a
  serial line ([#161](https://github.com/h3xc4t/charon/issues/161)).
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
- [ ] IOCP receives on Windows `AF_UNIX` streams that cannot miss the peer's close
  ([socket quirks](../quirks.md)), as the pool's no longer do.

## Processes

- [ ] Start a child in a cgroup with `CLONE_INTO_CGROUP`.
- [ ] Start a child in a Windows job object.
- [ ] Run the `spawn` test target on Solaris.

## Devices and Redox

- [ ] Line events on Windows communication ports (`WaitCommEvent`).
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
  ([#154](https://github.com/h3xc4t/charon/issues/154)).
