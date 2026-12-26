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

- [ ] Release the bindings, which cover the entire inventory but are provisional and not uploaded
  ([language APIs and bindings](language-bindings.md)). They stay provisional until the native
  sign-off in [#42](https://github.com/h3xc4t/charon/pull/42), which needs hardware.
- [ ] An asynchronous Rust API above operations: files, sockets and streams on `task::Driver`, the
  I/O traits of the ecosystem, and drivers for Tokio, smol, compio, monoio and their like that
  need no helper thread.

## Tests

- [ ] Undiagnosed bugs, such as races, and upstream bugs to report
  ([#154](https://github.com/h3xc4t/charon/issues/154)).
