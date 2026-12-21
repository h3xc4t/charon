# Backend and engine roadmap

The active [GitHub pull request stack](https://github.com/h3xc4t/charon/pulls)
shows the current merge order and status. Start at the lowest unmerged PR.
Use the [stack workflow](../github-workflow.md#pull-request-stacks) to inspect
and synchronize the stack after each merge.

## Feature stack

[QUIC](../quic.md) covers the provider, fixed-peer API, local channels and segmented records.
The [transport inventory](quic-datagram-transports.md)
separates available socket operations from draft adapters and native checks.
Each carrier needs a verified two-way path. Fixture-dependent drafts remain
gated by their acceptance criteria.

| Order | Work | Pull requests |
|---|---|---|
| 1 | [Checked native record conversions](checked-records.md) | [#152](https://github.com/h3xc4t/charon/pull/152) |
| 2 | IP socket carriers and SCTP records | [#129](https://github.com/h3xc4t/charon/pull/129) |
| 3 | Hyper-V sockets and VM carriers | [#130](https://github.com/h3xc4t/charon/pull/130) |
| 4 | Bluetooth L2CAP and RFCOMM carriers | [#131](https://github.com/h3xc4t/charon/pull/131) |
| 5 | CAN XL, ISO-TP, J1939 and raw CAN carriers | [#132](https://github.com/h3xc4t/charon/pull/132) |
| 6 | IEEE 802.15.4 radio transport | [#133](https://github.com/h3xc4t/charon/pull/133) |
| 7 | TIPC and Netlink userspace transports | [#134](https://github.com/h3xc4t/charon/pull/134) |
| 8 | Raw Ethernet and packet device carriers | [#135](https://github.com/h3xc4t/charon/pull/135) |
| 9 | TUN, TAP and virtual interface carriers | [#136](https://github.com/h3xc4t/charon/pull/136) |
| 10 | Bidirectional IPC message carriers | [#137](https://github.com/h3xc4t/charon/pull/137) |
| 11 | Shared-memory packet queues | [#138](https://github.com/h3xc4t/charon/pull/138) |
| 12 | Redox network and IPC carriers | [#139](https://github.com/h3xc4t/charon/pull/139) |
| 13 | UART, USB, SPI and I²C peer transports | [#140](https://github.com/h3xc4t/charon/pull/140) |
| 14 | Cross-platform child process spawning | [#123](https://github.com/h3xc4t/charon/pull/123) |
| 15 | Redox scheme completion rings | [#114](https://github.com/h3xc4t/charon/pull/114) |
| 16 | Kernel zero-copy receive modes | [#55](https://github.com/h3xc4t/charon/pull/55) |
| 17 | RDMA and InfiniBand verbs | [#124](https://github.com/h3xc4t/charon/pull/124) |
| 18 | Linux packet rings | [#82](https://github.com/h3xc4t/charon/pull/82) |
| 19 | Linux AF_XDP | [#36](https://github.com/h3xc4t/charon/pull/36) |
| 20 | Typed SPI transactions (hardware-gated) | [#92](https://github.com/h3xc4t/charon/pull/92) |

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
