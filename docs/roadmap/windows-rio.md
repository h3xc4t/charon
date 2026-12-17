# Windows RIO: planned work

The `WinRio` secondary runs `Send` and `Recv` from registered slabs on
TCP sockets registered with `Engine::register_for_rio`
([RIO](../quirks.md#windows-rio)). Planned:

- [ ] Verify `AcceptEx` into a flagged socket, then let `Accept` on a
  flagged listener hand back sockets ready for `register_for_rio`.
- [ ] Reserve slices instead of whole slab registrations: a send and a
  receive on disjoint slices of one registration both completed natively.
- [ ] A per-socket request-queue depth in `Config` instead of the fixed 4
  receives and 4 sends.
- [ ] UDP through `RIOSendEx` and `RIOReceiveEx`, once `SendMsg` and
  `RecvMsg` can name registered buffers.

Update architecture, coverage and quirks alongside each route, and record
native execution separately from cross-target checks.

[RIOSend buffer lifetime](https://learn.microsoft.com/en-us/windows/win32/api/mswsock/nc-mswsock-lpfn_riosend) · [RIO completion queues](https://learn.microsoft.com/en-us/windows/win32/api/mswsock/nc-mswsock-lpfn_riocreatecompletionqueue)
