# Windows registered socket I/O

Start with registered buffer sends and receives on one verified socket kind. Use the Windows socket lifecycle and completion integration plans.

## Completion integration and quirks

- **Native IOCP integration (`RIO_IOCP_COMPLETION`):** Configure `RIOCreateCompletionQueue` with `RIO_NOTIFICATION_COMPLETION { Type: RIO_IOCP_COMPLETION }` targeting the primary IOCP handle with a dedicated sentinel completion key and engine-owned `OVERLAPPED`.
- **Reset/drain/rearm order:** Pin the one-shot notification protocol from [backend completion integration](backend-completion-integration.md):
  1. Arm with `RIONotify(cq)` only when `rio_in_flight > 0` and `!notify_armed`.
  2. When IOCP delivers the RIO sentinel key, clear `notify_armed = false` before draining.
  3. Drain `RIODequeueCompletion` in a loop until it returns 0.
  4. If `rio_in_flight > 0`, call `RIONotify(cq)` to rearm (`RIONotify` posts immediately to IOCP if new completions arrived between drain and rearm).

## Implementation and acceptance

- [ ] Probe extension-table availability and compatible socket creation. Establish request and completion capacities and register slab ranges with dedicated identities.
- [ ] Reserve the whole `RIO_BUFFERID` for an in-flight send. Admit a send only when the registration has no outstanding sends or receives. Return the conflicting request intact with `Busy` until terminal completion, including after cancellation is requested. Key the reservation by registration across socket queues.
- [ ] Specify which mechanism owns the wait, how `RIO_IOCP_COMPLETION` notifications are armed and drained, and how cancellation or socket close affects completion and registration lifetime.
- [ ] With one send in flight, submit a send and a receive using disjoint slices of its registration. Verify both refusals and retry after terminal completion. Also verify a pending receive blocks a send on that registration and a separate, nonoverlapping registration can make progress.
- [ ] Test native loopback with two requests and generation reuse, late completions, full queues, failed registration and release ordering. Exercise ordinary IOCP routing alongside the selected coexistence mode.
- [ ] Route stream starts through the engine's ordinary candidate order. `AcceptMultishot`, `RecvMultishot` and their single-shot fallbacks now start on the primary directly, bypassing `offer_all`, so RIO cannot serve `RecvMultishot` although its routing row lists it. Keep IOCP as the next candidate when RIO declines.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Sockets](../sockets.md) · [Backend integration](backend-completion-integration.md)

[RIOSend buffer lifetime](https://learn.microsoft.com/en-us/windows/win32/api/mswsock/nc-mswsock-lpfn_riosend) · [RIO completion queues](https://learn.microsoft.com/en-us/windows/win32/api/mswsock/nc-mswsock-lpfn_riocreatecompletionqueue)
