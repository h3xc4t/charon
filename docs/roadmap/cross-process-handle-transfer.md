# Cross-process handles and handle-backed buffers

Define SendHandles and RecvHandles on the typed message and descriptor ownership contracts. Begin with local Unix SCM_RIGHTS.

## Implementation and acceptance

- [x] Send one marker byte and a bounded list of copied Unix descriptors
  through Linux epoll, FreeBSD kqueue and macOS kqueue. Keep the originals
  open and return them after completion or cancellation.
- [x] Send and receive Unix descriptors through io_uring with per-slot
  storage. Verify atomic close-on-exec, linked completion, cancellation,
  transport retention and cleanup of automatically attached process descriptors.
- [x] Receive a marker and Unix descriptors through Linux epoll and FreeBSD
  kqueue with `MSG_CMSG_CLOEXEC`. Drain all delivered descriptors and
  close them on truncation. Verify macOS refuses before consuming the
  queued message.
- [x] Verify cleanup under `RLIMIT_NOFILE` on Linux and FreeBSD. Preserve
  the truncation receipt on Linux and the kernel error and uncertain
  effect on FreeBSD.
- [x] Verify the system-wide descriptor limit on a disposable kernel
  (`rights_at_system_file_limit`, Linux 6.1). `SO_PASSPIDFD` at that
  limit needs Linux 6.5 or later and remains unverified.
- [x] On macOS, receive with late `FD_CLOEXEC` under the T1 opt-in
  `Quirks::RECV_HANDLES_LATE_CLOEXEC` (Q13). The native arm64 handle
  suite passed in debug and release, including both Q13 settings.
- [ ] Send and adopt Windows handles and sockets as specified in
  [Windows transport](#windows-transport-planned).
- [x] Keep peer-writable bytes outside safe CPU views, and test two-process
  round trips, multiple handles, peer exit, truncation, cancellation,
  stale registration, a full descriptor table and no descriptor leaks on
  Linux io_uring and epoll. A peer's sealed memfd maps into a `ReadOnly`
  view; an unsealed one is refused intact
  (`a_peer_memfd_maps_read_only_only_when_sealed`).
- [x] Send a Unix descriptor from a typed `HandleSource` and return
  checked `(offset, len)` for caller framing.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Sockets](../sockets.md) · [Architecture](../architecture.md) · [Quirks](../quirks.md)

## Native Unix baseline

A one-byte message carried one pipe descriptor over both stream and
datagram socket pairs on Linux 6.8 arm64, FreeBSD 15.1 arm64 and macOS
27.2.1 arm64. The receiver could read from the pipe after the sender
closed its descriptor. Without a receive flag, the new descriptor lacked
`FD_CLOEXEC` even though the sender's descriptor had it set.

Linux and FreeBSD both set `FD_CLOEXEC` on receipt with
`MSG_CMSG_CLOEXEC`. macOS lacks the flag. The macOS probe set
`FD_CLOEXEC` successfully after receipt, which is the path the T1
opt-in must gate. This probe exercised one descriptor per message.

## Windows transport (planned)

Windows has no `SCM_RIGHTS`: the sender places a copy in the receiver's
handle table and sends its value as bytes. Probed on Windows Server 2025
x64 (`xprobe`, two processes):

| Observation | Result |
|---|---|
| `WSADuplicateSocketW` | Creates the receiver's copy at once (handle count +1) |
| `WSASocketW(FROM_PROTOCOL_INFO, ..., WSA_FLAG_NO_HANDLE_INHERIT)` | Returns the handle value in `dwProviderReserved`; the copy stays inheritable |
| Forged `WSAPROTOCOL_INFOW` naming a socket the receiver owns | `WSASocketW` returns that socket: an alias |
| Undelivered `WSADuplicateSocketW` copy | Keeps the connection open until the receiver exits; `DuplicateHandle(..., DUPLICATE_CLOSE_SOURCE)` on `dwProviderReserved` closes it (undocumented field) |
| `DuplicateHandle(..., bInheritHandle = FALSE)` | Non-inheritable copy; `DUPLICATE_CLOSE_SOURCE` closes an undelivered one |
| `DuplicateHandle` of a TCP or `AF_UNIX` socket, no layered provider installed | The receiver associates it with its port, sends on it, finds it non-inheritable, and `closesocket` closes it |
| Sender's handle associated with an IOCP | Receiver's `CreateIoCompletionPort` fails with `ERROR_INVALID_PARAMETER` (87), for sockets and files |
| Target process handle without `PROCESS_DUP_HANDLE` | `DuplicateHandle` fails with `ERROR_ACCESS_DENIED` |

Consequences:

- Receipt adopts a handle value the peer chose, on both routes, so a
  lying peer can alias a handle the receiver already owns. Adoption is T2
  (`unsafe`) for sockets and handles alike.
- A sent handle must not be associated with any completion port, the
  sender's included. The engine refuses a registered descriptor as a
  source; `Engine::detach` first removes the association.
- The caller supplies an open target process handle with
  `PROCESS_DUP_HANDLE` and permission for `GetProcessId`. Compare its
  PID with `SIO_AF_UNIX_GETPEERPID` before duplicating. The two-process
  Windows 11 ARM64 probe (build 26200) returned the peer's nonzero PID
  on both ends and reported zero bytes returned. Initialize the
  `ULONG` output to zero and require it to equal the target PID.
- The same probe duplicated a non-inheritable event. The child
  signaled and closed the copy, and the parent observed the original
  event signal. An originally non-inheritable UDP socket yielded an
  inheritable socket in the child after `WSADuplicateSocketW` and
  `WSASocketW(..., WSA_FLAG_NO_HANDLE_INHERIT)`.

Proposed shape:

- **Duplication:** Start with ordinary handles via `DuplicateHandle`
  and `bInheritHandle = FALSE`. Microsoft directs sockets through
  `WSADuplicateSocketW`, which goes through the provider.
  Keep the socket route planned until it has an inheritance gate (P10)
  and a cleanup contract for transfer failure. Both tested Windows
  builds produce an inheritable copy. The observed raw rollback uses
  `dwProviderReserved` outside its documented contract.
  [Microsoft duplication contract](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle)
- **Framing:** one record per message on the connected stream: the marker
  byte, a count byte, then per handle a kind byte (socket or handle) and
  the 64-bit little-endian handle value. The engine sends the whole
  record with the existing IOCP `Send`, continuing after short writes.
- **Rollback:** if no byte of the record was sent (refusal, failure or
  cancellation), the engine closes every copy with
  `DUPLICATE_CLOSE_SOURCE` and the completion reports `NoEffect`. After
  a partial record, the receiver may hold some values, so the engine
  closes nothing: the completion reports `Uncertain` and the stream is
  out of frame.
- **Receipt:** a T2 `unsafe` receive reads one record and adopts each
  value as an `OwnedDescriptor` (`OwnedSocket` or `OwnedHandle` by kind),
  closing it exactly once. The safe `RecvHandles` refuses on Windows.
