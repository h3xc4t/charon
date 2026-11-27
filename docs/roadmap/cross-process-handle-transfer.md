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
- [x] Verify `rights_at_system_file_limit` on Linux 6.8 ARM64 with
  io_uring and epoll. At `ENFILE`, ordinary rights reuse open files.
  `SO_PASSPIDFD` needs a new file and truncates the receipt. Both
  profiles verify descriptor counts and recovery.
- [x] On macOS, receive with late `FD_CLOEXEC` under the T1 opt-in
  `Quirks::RECV_HANDLES_LATE_CLOEXEC` (Q13). The native arm64 handle
  suite passed in debug and release, including both Q13 settings.
- [x] Send and adopt ordinary Windows handles on IOCP using the T2
  receive API. Verify the parent-child transfer, wrong-peer refusal,
  cancellation and partial-frame effects.
- [x] Transfer Winsock sockets behind Q14 and the T2 provider vouch.
  Windows ARM64 verifies intact default refusal and mixed delivery.
- [x] Keep peer-writable bytes outside safe CPU views, and test two-process
  round trips, multiple handles, peer exit, truncation, cancellation,
  stale registration, a full descriptor table and no descriptor leaks on
  Linux io_uring and epoll. A peer's sealed memfd maps into a `ReadOnly`
  view; an unsealed one is refused intact
  (`a_peer_memfd_maps_read_only_only_when_sealed`).
- [x] Send a descriptor from a typed `HandleSource` and return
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

## Windows transport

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
  `PROCESS_DUP_HANDLE` and permission for `GetProcessId`. Retain the
  handle to the intended process while establishing the connection,
  so that its PID cannot be recycled during transfer. Compare that PID
  with `SIO_AF_UNIX_GETPEERPID` before duplicating. The two-process
  Windows 11 ARM64 probe (build 26200) returned the peer's nonzero PID
  on both ends and reported zero bytes returned. Initialize the
  `ULONG` output to zero and require it to equal the target PID.
- The same probe duplicated a non-inheritable event. The child
  signaled and closed the copy, and the parent observed the original
  event signal. An originally non-inheritable UDP socket yielded an
  inheritable socket in the child after `WSADuplicateSocketW` and
  `WSASocketW(..., WSA_FLAG_NO_HANDLE_INHERIT)`.

The stream frame carries a marker, handle count and socket bitmap.
Ordinary entries carry a little-endian 64-bit handle value. Socket
entries carry a Winsock provider record. IOCP accumulates one complete
frame and rejects invalid sizes or duplicate ordinary values before
adoption.

Ordinary transfers use non-inheritable `DuplicateHandle` copies.
`WinHandleReceive::new` vouches for the selected transport and exclusive
ownership. Winsock transfers use `WSADuplicateSocketW` with Q14 and
`WinHandleReceive::with_sockets`. The receiver clears inheritance after
adopting the provider record. If a send fails before transferring any
bytes, the engine closes undisclosed ordinary copies. It reports
`Uncertain` when provider copies could remain in the peer or framing
was partial.
[Microsoft duplication contract](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle)
