# Zero-copy receive

`SyscallOp::RecvZeroCopy` models kernel RX zero-copy primitives through
`RecvZeroCopyMode`. No driver implements one, so
`Engine::supports(SyscallOpKind::RecvZeroCopy)` is `false` and every
submission returns `Unsupported` intact, without degrading to a copying
`Recv` ([quirks](../quirks.md)). Start with Linux io_uring
`IORING_OP_RECV_ZC`; the Windows `WinRio` mode belongs to the
[registered socket I/O plan](https://github.com/h3xc4t/charon/pull/71).

## Implementation and acceptance

- [ ] `IoUringIfq` (Linux 6.15 and later): probe `IORING_REGISTER_ZCRX_IFQ`
  and `IORING_OP_RECV_ZC` by attempt. Register the interface queue and its
  refill ring at engine startup, sized there. The NIC needs header-data
  split and flow steering; a probe that fails leaves the route inactive.
  `ZCRX_REG_NODEV` copies in software and stays excluded.
- [ ] Ownership: the engine owns each received buffer until the caller
  returns it through the refill ring. A buffer handed to the caller must
  not be reused before its return; teardown drains in-flight receives and
  reclaims every buffer the caller still holds, or leaks the area when
  quiescence cannot be established.
- [ ] Capacity: a full refill ring or exhausted area is `Busy` and never
  spills to a copying receive. Pin exhaustion, cancellation, stale IDs and
  teardown on a native NIC fixture with the feature.
- [ ] Evaluate `DevmemTcp` (`MSG_SOCK_DEVMEM`, `SCM_DEVMEM_DMABUF`, Linux
  6.12 and later) and legacy `TcpMmap` (`TCP_ZEROCOPY_RECEIVE`) against the
  same contract. Record each as planned, refused or absent with its reason.
- [ ] Measure the copy saved against `Recv` on the same fixture before
  claiming a benefit.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Coverage](../coverage.md) · [Quirks](../quirks.md)

[io_uring zero-copy Rx](https://docs.kernel.org/networking/iou-zcrx.html) · [Device memory TCP](https://docs.kernel.org/networking/devmem.html)
