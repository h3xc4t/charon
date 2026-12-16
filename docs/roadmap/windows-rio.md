# Windows registered socket I/O

Planned. RIO (`Backend::WinRio`) serves `Send` and `Recv` on IPv4 and IPv6 TCP stream sockets the caller opts in, from slab buffers registered with the engine.

## Native findings

Measured on Windows Server 2025 (build 26100) with a standalone probe program. These set the contract below.

| Finding | Observed |
|---|---|
| Socket flag | `RIOCreateRequestQueue` needs a socket created with `WSA_FLAG_REGISTERED_IO`; others fail with `WSAEOPNOTSUPP` (10045). `accept` inherits the listener's flag. |
| RIO-only socket | On a flagged socket, overlapped `WSASend` and `WSARecv` and blocking `send` fail with `WSAENOTSOCK` (10038), with or without a request queue or port association. `ConnectEx`, `setsockopt` and `shutdown` work. |
| Irreversible | A second `RIOCreateRequestQueue` on a socket fails with `WSAEFAULT` (10014), even after its completion queue is closed. `RIOSend` on a queue whose completion queue is closed is accepted and its completion is lost. |
| Cancellation | `CancelIoEx` on the socket returns `ERROR_NOT_FOUND` (1168); `shutdown(SD_BOTH)` does not complete a pending receive. Only `closesocket` ends it, with `WSAECONNABORTED` (10053). |
| Notification | A completion queue with `RIO_IOCP_COMPLETION` posts one packet per `RIONotify` with the configured key and `OVERLAPPED` and 0 bytes. A second `RIONotify` while armed returns `WSAEALREADY` (10037); on a non-empty queue it posts at once. |
| Capacity | A request queue larger than the completion queue's free room, or a full request queue, fails with `WSAENOBUFS` (10055). More buffers than the queue allows fails with `WSAEINVAL` (10022). |
| Ranges | A slice outside its registration is accepted at submit and completes with `WSAEINVAL`. |
| Deregistration | `RIODeregisterBuffer` with a receive pending completes that receive with `WSAEINVAL` when data arrives and writes nothing. |
| Errors | Peer reset completes with `WSAECONNRESET` (10054); graceful close and short receives complete with status 0 and the byte count. |
| Blocking | `RIOSend` of 64 MiB returns in about 130 µs. |
| Loopback sends | A send completes in about 40 µs when the peer reads, and after about 1 s when it does not. |

## Contract

- **Opt-in per socket.** `Engine::register_for_rio` takes a caller-created IPv4 or IPv6 TCP stream socket with `WSA_FLAG_REGISTERED_IO`, connected or not. Listeners and UDP are refused. Other sockets use `register`.
- **Registration order.** Every other fallible step runs first. Creating the request queue is last because it cannot be undone. `WSAEOPNOTSUPP` refuses the socket; `WSAENOBUFS` (no completion-queue room) is `Busy`. Both return the descriptor.
- **Routing.** The socket keeps its port association for `Connect` (`ConnectEx`). Its attachment makes IOCP and the pool decline `Send`, `Recv` and every other data-transfer kind before any syscall. RIO serves `Send` and `Recv` whose buffers lie in a slab registered with `Engine::register_slab`. Anything else on the socket, including `RecvMultishot`, other buffers and the message kinds, is `Unsupported`. A full request queue is `Busy` and never spills.
- **Buffers.** `register_slab` also registers the slab with `RIORegisterBuffer` when RIO is active. A send reserves its whole registration: a send is admitted only when the registration has no outstanding sends or receives. A conflicting request returns intact with `Busy` until terminal completion.
- **Cancellation closes the socket.** Any cancel of an in-flight RIO operation (explicit, a dropped task future, a deadline or a failed link) closes the socket. Every operation on it then ends with an error, so no stream bytes are silently consumed.
- **Lifetime.** Detach and parcel are `Unsupported`. Unregister closes the socket after its operations end and returns nothing.
- **Notification.** The completion queue posts to the primary port with the wake key and an engine-owned `OVERLAPPED`, so both the engine wait and the task readiness waiter wake as for other secondaries. The driver drains in `poll` and rearms while operations are in flight: arm only when `in_flight > 0` and not armed, clear the armed flag before draining, drain until `RIODequeueCompletion` returns 0, then rearm. `WSAEALREADY` means armed; `RIO_CORRUPT_CQ` is a driver error.
- **Teardown.** Close the RIO sockets, drain to zero in flight, deregister buffers, then close the completion queue. If operations never finish, leak the queue, buffers and sockets.

## Acceptance

- [ ] Driver, registration, routing and buffer reservation as above, with `Backend::WinRio` in coverage.
- [ ] Native loopback tests: send and receive, disjoint-slice refusal and retry, full queue, stale cookies, cancel closing the socket, unregister closing it, teardown with operations in flight. The peer must read before a send completion is expected.
- [ ] Native test: register an unconnected flagged socket, connect, then send.
- [ ] Route stream starts through `offer_all` (`AcceptMultishot`, `RecvMultishot` start on the primary directly today) so a RIO socket's `RecvMultishot` is refused, not sent to IOCP.
- [ ] Quirks entry `#windows-rio`, coverage rows and architecture updated with the route.

Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Sockets](../sockets.md) · [Secondary backends](../architecture.md#engine-and-routing)

[RIOSend buffer lifetime](https://learn.microsoft.com/en-us/windows/win32/api/mswsock/nc-mswsock-lpfn_riosend) · [RIO completion queues](https://learn.microsoft.com/en-us/windows/win32/api/mswsock/nc-mswsock-lpfn_riocreatecompletionqueue)
