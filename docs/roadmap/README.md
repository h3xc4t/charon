# Backend and engine roadmap

The active [GitHub pull request stack](https://github.com/h3xc4t/charon/pulls)
shows the current merge order and status. Start at the lowest unmerged PR.
Use the [stack workflow](../github-workflow.md#pull-request-stacks) to inspect
and synchronize the stack after each merge.

| Work | Pull requests |
|---|---|
| Native SocketCAN name fix | [#121](https://github.com/h3xc4t/charon/pull/121) |
| Protocol routing, zero-copy and compatibility backends | [#55](https://github.com/h3xc4t/charon/pull/55), [#82](https://github.com/h3xc4t/charon/pull/82), [#36](https://github.com/h3xc4t/charon/pull/36), [#37](https://github.com/h3xc4t/charon/pull/37), [#83](https://github.com/h3xc4t/charon/pull/83) |
| Redox scheme completion rings | [#114](https://github.com/h3xc4t/charon/pull/114) |
| Process spawning | [#107](https://github.com/h3xc4t/charon/pull/107) |
| Deferred QUIC provider and typed datagram transports | [#119](https://github.com/h3xc4t/charon/pull/119), [#120](https://github.com/h3xc4t/charon/pull/120) |
| Native sign-off and language bindings | [#42](https://github.com/h3xc4t/charon/pull/42), [#43](https://github.com/h3xc4t/charon/pull/43) |

## Hardware stack

Work deferred until a physical fixture can verify it stays out of the main
stack (see [stacks](../github-workflow.md#pull-request-stacks)):

| Work | Pull requests | Needs |
|---|---|---|
| Remaining system socket families | [#118](https://github.com/h3xc4t/charon/pull/118) | Isolated Apple kernel-event/control and link fixtures; Linux TIPC/802.15.4 kernels and AF_ALG compatibility policy |
| Device operations | [#92](https://github.com/h3xc4t/charon/pull/92) | Linux SPI controller and device |

## Dependencies

Classify operation exposure before expanding the API. Keep redundant
opcodes and queue management internal. Land descriptor and buffer ownership
before dependent graph, registered I/O and packet routes. Probe host and
device capabilities before enabling a backend.

Typed packet and CAN addresses are shipped. AF_XDP ring execution remains
deferred to its [dedicated plan](af-xdp.md); verify remote memory permissions
before one-sided RDMA.

Collect [native evidence](../native-kernel-verification.md) with each
implementation. Complete native sign-off before freezing the C ABI.
