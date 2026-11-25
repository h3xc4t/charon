# Typed socket messages and ancillary data

Land ordinary typed datagram SendMsg and RecvMsg first. Reserve the cross-process handle lifecycle for its own plan.

## Implementation and acceptance

- [ ] Define typed address and control records, checked aligned lengths, bounded scatter/gather buffers and explicit payload and ancillary truncation. Select initial controls with native fixtures and keep unknown records inside the decode boundary. Limit the first `RecvMsg` slice to verified IPv4 and IPv6 UDP sockets. Reject `AF_UNIX` before `recvmsg`, where the kernel can install `SCM_RIGHTS` descriptors before decoding starts.
- [ ] Stage Linux io_uring and Unix readiness routes with stable per-slot descriptors and control storage. Extend to Apple/BSD and Windows after their native contracts are pinned. Add SendMsgZeroCopy as a separate slice using terminal release notifications.
- [ ] On Unix, queue a datagram carrying `SCM_RIGHTS` and confirm ordinary `RecvMsg` rejects it without consuming the datagram or increasing the receiver's open descriptor count.
- [ ] Verify empty datagrams, short buffers, truncated/malformed control data, cancellation, delayed zero-copy release and resource cleanup. Compare ordinary and zero-copy semantics on capable and declining routes.

## Native UDP baseline

Use loopback IPv4 and IPv6 with the packet-info socket option enabled.
The first typed receive records can cover the destination address and an
interface index where the kernel supplies one. An empty datagram still
has a sender address and packet info. With a four-byte datagram and two
buffers totalling three bytes, `recvmsg` returned three bytes and
`MSG_TRUNC` on both tested kernels.

| Kernel | IPv4 receive record | IPv6 receive record | Control truncation |
|---|---|---|---|
| Linux 6.8 ARM64 | `IP_PKTINFO`, 12 bytes, includes interface index | `IPV6_PKTINFO`, 20 bytes, includes interface index | `MSG_CTRUNC` with a one-byte control buffer or no control buffer |
| macOS 27.2.1 ARM64 | `IP_RECVDSTADDR`, four address bytes | `IPV6_PKTINFO`, 20 bytes, includes interface index | `MSG_CTRUNC` with a one-byte control buffer. Omitting the control buffer suppresses the flag |

When the caller requests no control data, report it as unrequested. For
a requested control buffer, surface the kernel's truncation flag
independently of payload truncation.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Sockets](../sockets.md) · [Coverage](../coverage.md) · [Verification](../verification.md)
