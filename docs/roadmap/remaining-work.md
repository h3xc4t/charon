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

- [ ] The option families that the [option catalogue](../options.md) lists as
  planned ([setup hooks](engine-contracts.md)).
- [ ] `SerialDrain` on Windows with `FlushFileBuffers`. It needs a serial line.
- [ ] Modem-line waits on the pool, behind `Quirks::POOL_MAY_WAIT`. They need a
  serial line ([#161](https://github.com/h3xc4t/charon/issues/161)).
- [ ] Compare the count of closures on rayon's threads with the load that `CpuBound`
  operations add, and decide whether a caller's own `rayon::ThreadPool` can be a place.

## Sockets and packets

- [ ] Remaining QUIC message contracts
  ([QUIC datagram transports](quic-datagram-transports.md)).
- [ ] Packet rings: hardware time stamps.
- [ ] `XdpSocket`: transmit time stamps (Linux 6.8 `XDP_TX_METADATA`). They need a network
  card whose driver gives them
  ([#161](https://github.com/h3xc4t/charon/issues/161)).
- [ ] `SIO_TIMESTAMPING` on Windows. It needs a network adapter that stamps frames
  ([quirks](../quirks.md#socket-families-and-privileges),
  [#161](https://github.com/h3xc4t/charon/issues/161)).

## Processes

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
