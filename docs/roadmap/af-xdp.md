# AF_XDP rings

Status: deferred. Typed `AF_PACKET` addresses do not create or configure
`AF_XDP` sockets. This plan owns AF_XDP device/queue selection, UMEM, and
fill/completion/RX/TX ring execution.

## Implementation and acceptance

- [ ] Add typed device and queue selection with an intact unsupported
  boundary when the kernel, driver or NIC lacks the requested mode.
- [ ] Define UMEM and ring ownership so buffers remain engine-owned through
  completion, cancellation and teardown; do not fall back from an explicit
  zero-copy request to copying.
- [ ] Probe queue and zero-copy capabilities before admission. Bound ring
  capacity and reserve completion headroom.
- [ ] Verify RX/TX, frame recycling, exhausted queues, pending teardown and
  unsupported modes on a native Linux NIC fixture.

AF_PACKET `PACKET_MMAP`/`TPACKET_V3` remains separate and is not included in
this plan.

[Socket catalogue](../sockets.md) · [Coverage](../coverage.md)
