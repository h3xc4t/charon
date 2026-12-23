# Backend and engine roadmap

The active [GitHub pull request stack](https://github.com/h3xc4t/charon/pulls)
shows the current merge order and status. Start at the lowest unmerged PR.
Use the [stack workflow](../github-workflow.md#pull-request-stacks) to inspect
and synchronize the stack after each merge.

## Feature stack

[QUIC](../quic.md) covers the provider, fixed-peer API, local channels, IP, VM, Bluetooth, CAN, IEEE 802.15.4, TIPC, Netlink, Ethernet, tunnel, message queue, shared memory and serial line carriers and segmented records.
The [transport inventory](quic-datagram-transports.md)
separates available socket operations from draft adapters and native checks.
Each carrier needs a verified two-way path. Fixture-dependent drafts remain
gated by their acceptance criteria.

| Order | Work | Pull requests |
|---|---|---|
| 1 | [Remaining work](remaining-work.md): planned coverage, options, sockets and processes | [#159](https://github.com/h3xc4t/charon/pull/159) |

## Blocked work

[Redox scheme rings](redox-rings.md) wait for a Redox image that serves them. These
pull requests need hardware and form a stack of their own.

| Work | Pull requests |
|---|---|
| Kernel zero-copy receive modes | [#55](https://github.com/h3xc4t/charon/pull/55) |
| Typed SPI transactions | [#92](https://github.com/h3xc4t/charon/pull/92) |

## Final stack

Run these only after the feature stack and its follow-ups land. Keep the
native verification branch synchronized with main during the feature work.

| Work | Pull requests |
|---|---|
| Native kernel verification and integration sign-off | [#42](https://github.com/h3xc4t/charon/pull/42) |
| Final [language APIs and bindings](language-bindings.md) | [#159](https://github.com/h3xc4t/charon/pull/159) |

## Dependencies

Classify operation exposure before expanding the API. Keep redundant
opcodes and queue management internal. Land descriptor and buffer ownership
before dependent graph, registered I/O and packet routes. Probe host and
device capabilities before enabling a backend.

Verify remote memory permissions before one-sided RDMA.

Typed V4L2 requests need ownership that spans two operations: the driver keeps
a buffer from `VIDIOC_QBUF` to `VIDIOC_DQBUF`. Decide on them once a consumer
has a decoder; `PollReady` already waits for finished requests.

Collect [native evidence](../native-kernel-verification.md) with each
implementation. Complete native sign-off before freezing the C ABI.
