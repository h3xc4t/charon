# Backend and engine roadmap

The active [GitHub pull request stack](https://github.com/h3xc4t/charon/pulls)
shows the current merge order and status. Start at the lowest unmerged PR.
Use the [stack workflow](../github-workflow.md#pull-request-stacks) to inspect
and synchronize the stack after each merge.

## Feature stack

The SocketCAN regression fix is the prerequisite for clean Linux suites.
Broad plans follow first so their implementation slices and deferrals can
be identified before dependent work. Fixture-dependent drafts remain gated
by their documented acceptance criteria.

| Order | Work | Pull requests |
|---|---|---|
| 1 | Linux SocketCAN name fix | [#121](https://github.com/h3xc4t/charon/pull/121) |
| 2 | Compatibility backend inventory | [#122](https://github.com/h3xc4t/charon/pull/122) |
| 3 | Remaining system socket families | [#118](https://github.com/h3xc4t/charon/pull/118) |
| 4 | Portable QUIC TLS provider and protocol routing | [#119](https://github.com/h3xc4t/charon/pull/119) |
| 5 | Typed QUIC datagram transports | [#120](https://github.com/h3xc4t/charon/pull/120) |
| 6 | Cross-platform child process spawning | [#123](https://github.com/h3xc4t/charon/pull/123) |
| 7 | Redox scheme completion rings | [#114](https://github.com/h3xc4t/charon/pull/114) |
| 8 | Kernel zero-copy receive modes | [#55](https://github.com/h3xc4t/charon/pull/55) |
| 9 | RDMA and InfiniBand verbs | [#124](https://github.com/h3xc4t/charon/pull/124) |
| 10 | Linux packet rings | [#82](https://github.com/h3xc4t/charon/pull/82) |
| 11 | Linux AF_XDP | [#36](https://github.com/h3xc4t/charon/pull/36) |
| 12 | Typed SPI transactions (hardware-gated) | [#92](https://github.com/h3xc4t/charon/pull/92) |

## Final stack

Run these only after the feature stack and its follow-ups land. Keep the
native verification branch synchronized with main during the feature work.

| Work | Pull requests |
|---|---|
| Native kernel verification and integration sign-off | [#42](https://github.com/h3xc4t/charon/pull/42) |
| Final language APIs and bindings | [#43](https://github.com/h3xc4t/charon/pull/43) |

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
