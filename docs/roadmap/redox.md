# Redox OS readiness

The pool-only `x86_64-unknown-redox` build runs on Redox kernel 0.5.12.
The native event scheme also reports pipe and Unix-stream readiness with
registration cookies and explicit removal. A dedicated primary driver is
feasible and remains planned.

## Readiness driver plan

- Open `/scheme/event` with nonblocking and close-on-exec flags. Encode
  each registration as three machine words (descriptor, event flags,
  completion cookie). Decode and validate returned records as integers.
- Register the engine's wake descriptor and establish how to wait with a
  deadline. Probe writable readiness, level/edge semantics, hangups and
  whether removing an association also discards queued events.
- Use generation-tagged operations and explicit registration removal to
  implement one-shot delivery. Refuse blocking descriptors unless the
  operation has a proven bounded call, and preserve partial transfer data.
- Verify capacity, cancellation, stale events, teardown, socket and pipe
  half-closes, and simultaneous engines. Keep the pool-only configuration
  selectable. Extend the coverage matrix and engine routing tables.
- Investigate safe vectored transfers separately from relibc's gather and
  scatter implementation, and descriptor-relative metadata through relibc.

Build and run against a matching SDK and guest. See [native runs](../native-runs.md)
and the [native checklist](../native-kernel-verification.md).
