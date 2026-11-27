# Typed socket messages and ancillary data

Land ordinary typed datagram SendMsg and RecvMsg first. Reserve the cross-process handle lifecycle for its own plan.

## Implementation and acceptance

- [x] Define typed address and control records, checked aligned lengths, bounded scatter/gather buffers and explicit payload and ancillary truncation. Select initial controls with native fixtures and keep unknown records inside the decode boundary. Limit the first `RecvMsg` slice to verified IPv4 and IPv6 UDP sockets. Reject `AF_UNIX` before `recvmsg`, where the kernel can install `SCM_RIGHTS` descriptors before decoding starts.
- [x] On Unix, queue a datagram carrying `SCM_RIGHTS` and confirm ordinary `RecvMsg` rejects it without consuming the datagram or increasing the receiver's open descriptor count.
- [x] Verify empty datagrams, short buffers, truncated/malformed control data, cancellation, delayed zero-copy release and resource cleanup. Compare ordinary and zero-copy semantics on capable and declining routes.

- [x] Send ordinary typed IPv4 and IPv6 UDP messages through Linux epoll
  and macOS kqueue. Support a connected peer or explicit destination,
  source packet info, bounded payload segments, empty datagrams and
  cancellation before readiness.
- [x] Receive ordinary typed IPv4 and IPv6 UDP messages through Linux
  epoll and macOS kqueue. Verify independent truncation, empty payloads,
  cancellation and intact refusal of queued Unix descriptor rights.

- [x] Send and receive IPv4 and IPv6 UDP messages through FreeBSD kqueue.
  Verify FreeBSD IPv4 source and destination controls and independent
  truncation on FreeBSD 15.1 arm64. See the [socket catalogue](../sockets.md).

- [x] Send IPv4 and IPv6 messages through Windows IOCP. Verify explicit
  destinations, connected sends, packet info and empty datagrams on ARM64.
- [x] Receive IPv4 and IPv6 messages through Windows IOCP. Verify packet
  info, independent truncation, empty datagrams and cancellation of one
  pending receive while another completes on ARM64.

- [x] Stage ordinary io_uring message requests with generation-checked
  metadata and retain each verified socket through completion.

- [x] Add `SendMsgZeroCopy` through io_uring. Retain every segment until
  release and refuse the operation intact on copying backends.

## Native UDP baseline

Use loopback IPv4 and IPv6 with the packet-info socket option enabled.
Both tested kernels delivered the destination address and interface
index, including on empty datagrams. Both accepted IPv4 and IPv6 send
packet info with the loopback source address and interface. With a
four-byte datagram and two buffers totalling three bytes, `recvmsg`
returned three bytes and `MSG_TRUNC` on both kernels.

| Kernel | IPv4 receive record | IPv6 receive record | Control truncation |
|---|---|---|---|
| Linux 6.8 ARM64 | `IP_PKTINFO`, 12 bytes, includes interface index | `IPV6_PKTINFO`, 20 bytes, includes interface index | `MSG_CTRUNC` with a one-byte control buffer or no control buffer |
| macOS 27.2.1 ARM64 | `IP_PKTINFO`, 12 bytes, includes interface index | `IPV6_PKTINFO`, 20 bytes, includes interface index | `MSG_CTRUNC` with a one-byte control buffer. Omitting the control buffer suppresses the flag |

When the caller requests no control data, report it as unrequested. For
a requested control buffer, surface the kernel's truncation flag
independently of payload truncation.

When control storage ends inside IPv4 packet info, both kernels set
`MSG_CTRUNC`. Linux shortens `cmsg_len` to fit the bytes written. Darwin
keeps the full length, which can exceed the returned `msg_controllen`.
Publish packet info only from a complete record within the returned
bytes and with the full ABI payload size. The datagram payload remains
available when control data is incomplete.

Admit the exact family, socket type and protocol before staging a
receive. On Linux use `SO_DOMAIN`, `SO_TYPE` and `SO_PROTOCOL`. macOS can
reuse the existing `socket_info` call to `PROC_PIDFDSOCKETINFO`. A
native probe distinguished IPv4 and IPv6 UDP, IPv4 ICMP datagrams and
Unix datagrams using its `soi_family`, `soi_type` and `soi_protocol`
fields. Refuse the route intact when the platform cannot verify the
socket.

## Windows IOCP baseline

The Windows 11 arm64 engine passed 237 library tests in debug, with one
storage-fixture test ignored. The guest rebooted during release compilation;
the arm64 release run remains open. Windows Server 2025 x64 (build 26100)
passed 237 library tests in debug and release, with the resolver test that
needs an unanswering server ignored.
[Native verification](https://github.com/h3xc4t/charon/pull/42)

On Windows 11 Pro ARM64 build 26200, `WSASendMsg` completed
synchronously on IPv4 and IPv6 loopback and still queued an IOCP
packet with the same byte count. The fixture sent two buffers with
source packet info to an explicit destination and to a connected
peer. A connected send with one zero-length buffer delivered an
empty datagram. `SO_PROTOCOL_INFOW` reported the family, socket type
and protocol needed for UDP admission.
[Winsock send contract](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-wsasendmsg)

On Windows 11 Pro ARM64 build 26200, `WSARecvMsg` returned
`WSA_IO_PENDING` for IPv4 and IPv6 UDP, even with a datagram queued.
When the control buffer fits, IOCP reports a successful packet with
the copied byte count. With payload or control truncation, the packet
reports `ERROR_MORE_DATA` and still supplies the copied byte count.
`MSG_TRUNC` and `MSG_CTRUNC` distinguish the two cases. Packet-info
control storage used 24 bytes for IPv4 and 40 for IPv6.

On control truncation, the provider reported the required control
length even when the supplied buffer was smaller or absent. Bound
decoding by the supplied capacity. Preserve the copied payload and
report independent truncation flags. Repeat the send and receive
provider cases and engine suites on Windows Server x64.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Sockets](../sockets.md) · [Coverage](../coverage.md) · [Verification](../verification.md)
