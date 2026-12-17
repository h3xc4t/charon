# Implementation order

Each draft targets the preceding branch. Merge from the top down. Before
deleting a merged branch, retarget its successor to main and check its diff.
Rebase descendants together when the implementation changes a shared contract.

Start collecting [native evidence](../native-kernel-verification.md) with
each implementation. Complete verification before freezing the C ABI.

| Order | Pull request |
| --- | --- |
| 1 | [#41 Index the remaining backend and engine roadmap](https://github.com/h3xc4t/charon/pull/41) |
| 2 | [#40 Plan Remaining syscall and legacy backend coverage](https://github.com/h3xc4t/charon/pull/40) |
| 3 | [#59 Classify public operations and internal opcodes](https://github.com/h3xc4t/charon/pull/59) |
| 4 | [#53 Build and lint the pool-only engine on illumos and Solaris](https://github.com/h3xc4t/charon/pull/53) |
| 5 | [#60 Complete filesystem and path operations](https://github.com/h3xc4t/charon/pull/60) |
| 6 | [#61 Complete filesystem watches and notifications](https://github.com/h3xc4t/charon/pull/61) |
| 7 | [#62 Complete vectored, stream and file transfers](https://github.com/h3xc4t/charon/pull/62) |
| 8 | [#63 Add typed process, pipe and synchronization operations](https://github.com/h3xc4t/charon/pull/63) |
| 9 | [#64 Classify device, provider and platform event operations](https://github.com/h3xc4t/charon/pull/64) |
| 10 | [#84 Plan serial port configuration, transfers and events](https://github.com/h3xc4t/charon/pull/84) |
| 11 | [#85 Plan typed SPI transactions](https://github.com/h3xc4t/charon/pull/85) |
| 12 | [#86 Plan typed I²C and SMBus transactions](https://github.com/h3xc4t/charon/pull/86) |
| 13 | [#56 Plan setup hooks, descriptor graph ports and sparse memory](https://github.com/h3xc4t/charon/pull/56) |
| 14 | [#65 Complete typed setup and backend configuration](https://github.com/h3xc4t/charon/pull/65) |
| 15 | [#66 Extend descriptor-producing graph edges](https://github.com/h3xc4t/charon/pull/66) |
| 16 | [#67 Define fixed I/O and registered buffer ownership](https://github.com/h3xc4t/charon/pull/67) |
| 17 | [#58 Plan typed socket family slices](https://github.com/h3xc4t/charon/pull/58) |
| 18 | [#68 Complete socket addresses and message controls](https://github.com/h3xc4t/charon/pull/68) |
| 19 | [#69 Complete BSD handle passing and notifier verification](https://github.com/h3xc4t/charon/pull/69) |
| 20 | [#57 Plan vectored and grouped kernel AIO and the macOS signal fallback](https://github.com/h3xc4t/charon/pull/57) |
| 21 | [#70 Extend Windows IoRing storage routes](https://github.com/h3xc4t/charon/pull/70) |
| 22 | [#71 Extend Windows RIO admission and datagrams](https://github.com/h3xc4t/charon/pull/71) |
| 23 | [#72 Measure and isolate Windows secondary wakeups](https://github.com/h3xc4t/charon/pull/72) |
| 24 | [#73 Complete mapping and memory advice routes](https://github.com/h3xc4t/charon/pull/73) |
| 25 | [#74 Wire sparse memory to a native driver](https://github.com/h3xc4t/charon/pull/74) |
| 26 | [#75 Complete planned fallback and resource-limit opt-ins](https://github.com/h3xc4t/charon/pull/75) |
| 27 | [#38 Plan Solaris and illumos readiness backends](https://github.com/h3xc4t/charon/pull/38) |
| 28 | [#54 Plan the Redox OS target](https://github.com/h3xc4t/charon/pull/54) |
| 29 | [#76 Add typed VM socket families](https://github.com/h3xc4t/charon/pull/76) |
| 30 | [#77 Add typed netlink and routing sockets](https://github.com/h3xc4t/charon/pull/77) |
| 31 | [#78 Add typed packet and CAN sockets](https://github.com/h3xc4t/charon/pull/78) |
| 32 | [#79 Add typed Bluetooth socket families](https://github.com/h3xc4t/charon/pull/79) |
| 33 | [#80 Classify remaining system socket families](https://github.com/h3xc4t/charon/pull/80) |
| 34 | [#81 Extend TLS and QUIC protocol routing](https://github.com/h3xc4t/charon/pull/81) |
| 35 | [#55 Plan io_uring zero-copy receive](https://github.com/h3xc4t/charon/pull/55) |
| 36 | [#82 Add Linux packet socket rings](https://github.com/h3xc4t/charon/pull/82) |
| 37 | [#36 Plan Linux AF_XDP backend](https://github.com/h3xc4t/charon/pull/36) |
| 38 | [#37 Plan InfiniBand and RDMA verbs backend](https://github.com/h3xc4t/charon/pull/37) |
| 39 | [#83 Evaluate remaining compatibility backends](https://github.com/h3xc4t/charon/pull/83) |
| 40 | [#42 Coordinate native kernel verification and run CI only on main](https://github.com/h3xc4t/charon/pull/42) |
| 41 | [#43 Plan final language APIs and bindings](https://github.com/h3xc4t/charon/pull/43) |

## Dependencies

Classify operation exposure before expanding the API. Keep redundant
opcodes and queue management internal. Land descriptor and buffer ownership
before dependent graph, registered I/O and packet routes. Probe host and
device capabilities before enabling a backend.

The illumos build precedes event ports and /dev/poll. Typed packet addresses
precede AF_XDP. Verify remote memory permissions before one-sided RDMA.
Review every remaining catalogue entry before native sign-off.
