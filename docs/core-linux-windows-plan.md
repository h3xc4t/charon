# Core, Linux and Windows plan

Start with typed Linux connect setup. The [coverage matrix](coverage.md)
records currently available routes.

## 1. Implement a narrow Linux ConnectSetup slice

- [ ] Wire the existing [ConnectSetup](options.md#after-creation) type into
  submission for registered TCP sockets, preserving the existing empty
  setup path. Start with a small set of already modelled post-connect
  options such as `TCP_NODELAY` and keepalive. Establish which options
  apply before or after connect before widening the supported fields.
- [ ] Validate an unsupported option before any connection attempt.
  Apply supported post-connect options before publishing success. Define
  the outcome if setup fails after connection or after changing an option.
  A registered socket may survive that failure, so its state and the
  peer-visible connection must be accounted for.
- [ ] Test successful setup, an empty setup, validation refusal, setup
  failure and cancellation on the applicable Linux primaries. Update the
  option catalogue and coverage with the shipped subset. Reuse that
  contract for a later Windows connect route.

## 2. Settle IOCP DNS cancellation semantics

- [ ] Exercise immediate and pending lookups, completion racing cancellation,
  repeated lookups and teardown using controlled fixtures on native Windows.
  Verify that each accepted lookup gets one terminal event, output buffers
  stay owned through completion, and cancelling one lookup cannot affect
  another.
- [ ] Establish what protects the cancellation handle if completion wins
  before the cancel call. Microsoft's invalid-handle result covers completed
  requests, and the documented lifetime ends at completion. Stress tests
  can detect failures, but cannot establish a lifetime guarantee. If the
  guarantee cannot be established, revise the implementation or classify
  the route under the [opt-in policy](../AGENTS.md#18-opt-ins). Update the
  [IOCP source contract](../src/sys/iocp.rs), coverage and quirks together.

[Microsoft lookup contract](https://learn.microsoft.com/en-us/windows/win32/api/ws2tcpip/nf-ws2tcpip-getaddrinfoexw) ·
[Microsoft cancellation contract](https://learn.microsoft.com/en-us/windows/win32/api/ws2tcpip/nf-ws2tcpip-getaddrinfoexcancel)

## 3. Extend the Linux raw command path

- [ ] Compare ring-wide `IORING_SETUP_SQE128` and mixed-width support against
  the kernels and Rust bindings Charon targets. Choose one capability-probed
  path for the first slice. Preserve existing 16-byte command behavior and
  reject large commands intact when the necessary mode is unavailable.
- [ ] Keep the new route behind the existing T3 gate. Check payload bounds,
  slot and queue accounting, kernel ownership of any attached buffer,
  cancellation and teardown. Pin the ABI layout and run a non-destructive
  native command on a compatible test device before marking the route built.

[Linux io_uring UAPI](https://github.com/torvalds/linux/blob/master/include/uapi/linux/io_uring.h)
