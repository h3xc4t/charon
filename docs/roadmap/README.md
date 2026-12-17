# Backend and engine roadmap

The [GitHub stack map](https://github.com/h3xc4t/charon/pull/41) shows the
current merge order and status. Start at the lowest unmerged PR. Rebase
dependent branches together after changes to an earlier layer, then check
the next PR's base and diff.

| Work | Pull requests |
|---|---|
| Coverage and exposure | [#40](https://github.com/h3xc4t/charon/pull/40), [#59](https://github.com/h3xc4t/charon/pull/59) |
| Filesystem, transfer and device operations | [#60](https://github.com/h3xc4t/charon/pull/60), [#61](https://github.com/h3xc4t/charon/pull/61), [#62](https://github.com/h3xc4t/charon/pull/62), [#63](https://github.com/h3xc4t/charon/pull/63), [#64](https://github.com/h3xc4t/charon/pull/64), [#84](https://github.com/h3xc4t/charon/pull/84), [#85](https://github.com/h3xc4t/charon/pull/85), [#86](https://github.com/h3xc4t/charon/pull/86) |
| Setup, descriptor graphs and registered buffers | [#56](https://github.com/h3xc4t/charon/pull/56), [#65](https://github.com/h3xc4t/charon/pull/65), [#66](https://github.com/h3xc4t/charon/pull/66), [#67](https://github.com/h3xc4t/charon/pull/67) |
| Socket messages and BSD notifications | [#58](https://github.com/h3xc4t/charon/pull/58), [#68](https://github.com/h3xc4t/charon/pull/68), [#69](https://github.com/h3xc4t/charon/pull/69) |
| Kernel AIO, Windows secondaries and memory | [#57](https://github.com/h3xc4t/charon/pull/57), [#70](https://github.com/h3xc4t/charon/pull/70), [#71](https://github.com/h3xc4t/charon/pull/71), [#72](https://github.com/h3xc4t/charon/pull/72), [#73](https://github.com/h3xc4t/charon/pull/73), [#74](https://github.com/h3xc4t/charon/pull/74), [#75](https://github.com/h3xc4t/charon/pull/75) |
| Platform readiness and socket families | [#38](https://github.com/h3xc4t/charon/pull/38), [#54](https://github.com/h3xc4t/charon/pull/54), [#76](https://github.com/h3xc4t/charon/pull/76), [#77](https://github.com/h3xc4t/charon/pull/77), [#78](https://github.com/h3xc4t/charon/pull/78), [#79](https://github.com/h3xc4t/charon/pull/79), [#80](https://github.com/h3xc4t/charon/pull/80) |
| Protocol routing, zero-copy and compatibility backends | [#81](https://github.com/h3xc4t/charon/pull/81), [#55](https://github.com/h3xc4t/charon/pull/55), [#82](https://github.com/h3xc4t/charon/pull/82), [#36](https://github.com/h3xc4t/charon/pull/36), [#37](https://github.com/h3xc4t/charon/pull/37), [#83](https://github.com/h3xc4t/charon/pull/83) |
| Native sign-off and language bindings | [#42](https://github.com/h3xc4t/charon/pull/42), [#43](https://github.com/h3xc4t/charon/pull/43) |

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
