# Backend and engine roadmap

The [GitHub stack](https://github.com/h3xc4t/charon/pull/108) shows the
current merge order and status. Start at the lowest unmerged PR. Rebase
dependent branches together after changes to an earlier layer, then check
the next PR's base and diff.

| Work | Pull requests |
|---|---|
| Platform readiness and socket families | [#38](https://github.com/h3xc4t/charon/pull/38), [#54](https://github.com/h3xc4t/charon/pull/54), [#76](https://github.com/h3xc4t/charon/pull/76), [#77](https://github.com/h3xc4t/charon/pull/77), [#78](https://github.com/h3xc4t/charon/pull/78), [#79](https://github.com/h3xc4t/charon/pull/79), [#80](https://github.com/h3xc4t/charon/pull/80) |
| Protocol routing, zero-copy and compatibility backends | [#81](https://github.com/h3xc4t/charon/pull/81), [#55](https://github.com/h3xc4t/charon/pull/55), [#82](https://github.com/h3xc4t/charon/pull/82), [#36](https://github.com/h3xc4t/charon/pull/36), [#37](https://github.com/h3xc4t/charon/pull/37), [#83](https://github.com/h3xc4t/charon/pull/83) |
| Process spawning | [#107](https://github.com/h3xc4t/charon/pull/107) |
| Native sign-off and language bindings | [#42](https://github.com/h3xc4t/charon/pull/42), [#43](https://github.com/h3xc4t/charon/pull/43) |

Outstanding memory and unsupported pool opt-ins are tracked in [#110](https://github.com/h3xc4t/charon/pull/110).

## Hardware stack

Work deferred until a physical fixture can verify it stays out of the main
stack (see [stacks](../github-workflow.md#pull-request-stacks)):

| Work | Pull requests | Needs |
|---|---|---|
| Device operations | [#92](https://github.com/h3xc4t/charon/pull/92) | Linux SPI controller and device |

## Dependencies

Classify operation exposure before expanding the API. Keep redundant
opcodes and queue management internal. Land descriptor and buffer ownership
before dependent graph, registered I/O and packet routes. Probe host and
device capabilities before enabling a backend.

The [illumos pool build](https://github.com/h3xc4t/charon/pull/53) supplies
the baseline for event ports and `/dev/poll`. Typed packet addresses precede
AF_XDP. Verify remote memory permissions before one-sided RDMA.

Collect [native evidence](../native-kernel-verification.md) with each
implementation. Complete native sign-off before freezing the C ABI.
