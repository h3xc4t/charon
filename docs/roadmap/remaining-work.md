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

## Sockets and packets

- [ ] `SendMsg` and `RecvMsg` for sockets other than UDP. Nothing waits for it
  ([QUIC datagram transports](quic-datagram-transports.md)).
- [ ] `XdpSocket`: transmit time stamps (Linux 6.8 `XDP_TX_METADATA`). They need a network
  card whose driver gives them
  ([#161](https://github.com/h3xc4t/charon/issues/161)).
- [ ] `SIO_TIMESTAMPING` on Windows. It needs a network adapter that stamps frames
  ([quirks](../quirks.md#socket-families-and-privileges),
  [#161](https://github.com/h3xc4t/charon/issues/161)).

## Processes

- [ ] Run the `spawn` test target on Solaris.

## Devices and Redox

- [ ] Redox shared memory between processes, and
  [scheme rings](redox-rings.md) once an image serves them.

## Language APIs

- [ ] The C ABI and bindings for the entire inventory, with asynchronous forms: C, C++,
  Zig, Python, Java, Kotlin, Swift, C#, Node, Ruby and Go
  ([language APIs and bindings](language-bindings.md)). C has its first step. The
  bindings stay provisional until the native sign-off in
  [#42](https://github.com/h3xc4t/charon/pull/42), which needs hardware, and
  until the other entries here are done.

## Tests

- [ ] Undiagnosed bugs, such as races, and upstream bugs to report
  ([#154](https://github.com/h3xc4t/charon/issues/154)).
