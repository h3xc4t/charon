# Windows socket registration and setup

Establish the IOCP socket lifecycle that Windows protocol, ancillary and RIO work can build on. Reuse the connect setup contract established in PR #19.

## Implementation and acceptance

- [x] Registered IPv4 and IPv6 TCP sockets: Windows `OwnedDescriptor` holds a handle or a socket, closed with `closesocket`. Registration refuses any other socket (`Unsupported`, intact) and a handle another port holds; unregister and detach remove the association, so a socket registers again here or with another engine. `AcceptEx` and `ConnectEx` come from each socket's provider; `Inline` creates overlapped, non-inheritable sockets.
- [x] `Socket`, `Bind` and `Listen` run in `Inline`; `Accept`, `Connect` and `Shutdown` through the completion port, with context updates, accepted-socket ownership (closed unless the accept succeeds), `AcceptSetup` on the accepted socket, connect setup refused intact, and an implicit wildcard bind before `ConnectEx` ([quirks](../quirks.md#windows-completion-port-sockets)).
- [x] `engine::windows_tests` covers accepts that find a waiting connection or wait for one, cancellation and teardown of receives, accepts and connects, the accept stream, a full engine refusing an accept as `Busy`, refusal and retry of registration, stale IDs, IPv4 and IPv6 loopback, a refused connect, and borrowed or non-IP targets refused intact, on Windows Server 2025.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Options](../options.md) · [Sockets](../sockets.md) · [Architecture](../architecture.md)
