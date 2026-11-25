# Windows registered socket I/O

Start with registered buffer sends and receives on one verified socket kind. Use the Windows socket lifecycle and completion integration plans.

## Implementation and acceptance

- [ ] Probe extension-table availability and compatible socket creation. Establish request and completion capacities and register slab ranges with dedicated identities.
- [ ] Reserve the whole `RIO_BUFFERID` for an in-flight send. Admit a send only when the registration has no outstanding sends or receives. Return the conflicting request intact with `Busy` until terminal completion, including after cancellation is requested. Key the reservation by registration across socket queues.
- [ ] Specify which mechanism owns the wait, how notifications are armed and drained, and how cancellation or socket close affects completion and registration lifetime.
- [ ] With one send in flight, submit a send and a receive using disjoint slices of its registration. Verify both refusals and retry after terminal completion. Also verify a pending receive blocks a send on that registration and a separate, nonoverlapping registration can make progress.
- [ ] Test native loopback with two requests and generation reuse, late completions, full queues, failed registration and release ordering. Exercise ordinary IOCP routing alongside the selected coexistence mode.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Sockets](../sockets.md)

[RIOSend buffer lifetime](https://learn.microsoft.com/en-us/windows/win32/api/mswsock/nc-mswsock-lpfn_riosend) · [RIO completion queues](https://learn.microsoft.com/en-us/windows/win32/api/mswsock/nc-mswsock-lpfn_riocreatecompletionqueue)
