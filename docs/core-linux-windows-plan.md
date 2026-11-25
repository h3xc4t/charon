# Linux and Windows verification plan

## Linux connect setup

`ConnectWithSetup` applies TCP nodelay and keepalive after a registered
stream socket connects. Admission checks `SO_TYPE` before connect.
The engine retains the socket until setup ends. See the
[option catalogue](options.md#after-creation) for the failure contract.

- [x] On io_uring and epoll, run `registered_connect_applies_setup_before_completion`,
  `connect_setup_refuses_unsupported_options_before_connect`,
  `connect_setup_failure_reports_the_live_connection` and
  `canceled_connect_setup_only_applies_on_success`.
  Done: Linux 7.3 x86_64 and Linux 6.8 arm64, debug and release.
- [x] With `CAP_NET_RAW`, run
  `connect_setup_refuses_raw_tcp_before_connect`. Check intact rejection
  and an unchanged peer on both primaries.
  Done: Linux 7.3 x86_64 in a user and network namespace
  (`unshare -rn`) and Linux 6.1 x86_64 as root, debug and release.
- [x] Run `graph_waits_for_connect_setup_before_starting_dependents`
  to check that setup failure prevents dependent graph nodes from starting.
  Done: Linux 7.3 x86_64 and Linux 6.8 arm64, debug and release.

## Windows name resolution

IOCP discards canceled results when it consumes the completion packet.
Winsock's optional cancel handle expires at callback entry. The engine
keeps the lookup record until the packet arrives and frees the result list
before returning a terminal event. A provider abort the engine did not
request is the lookup's own 30-second wait and fails with `TimedOut`.

- [ ] On Windows, run `pending_lookup_cancellation_discards_only_its_own_result`.
  Keep a successful numeric lookup pending until cancel, then release its
  callback. Require one canceled event with no addresses and one successful
  result for the other slot. Run the engine-level
  `canceled_lookup_cannot_discard_another_slots_result` as well.
- [ ] With a controlled resolver, exercise synchronous return, a delayed
  callback, a callback already queued when cancellation arrives, a timeout
  and scope teardown with work pending. Check one terminal event per lookup,
  slot reuse and empty canceled output.
  Written and type-checked for Windows, not yet run:
  `queued_callback_is_discarded_and_its_slot_reused`,
  `provider_abort_fails_as_a_timeout` and
  `teardown_leaves_a_pending_lookup_its_record_and_port`. Winsock's
  documentation names no code for an expired provider wait; the test
  assumes `WSA_E_CANCELLED`, so confirm the code natively. Synchronous
  return cannot be forced from a test and needs a native observation.

[Microsoft lookup contract](https://learn.microsoft.com/en-us/windows/win32/api/ws2tcpip/nf-ws2tcpip-getaddrinfoexw)

## Linux mixed-width raw commands

The hazmat constructor `uring_cmd128` uses `IORING_OP_URING_CMD128` when a
mixed-width ring and the opcode are available. Ring-wide
`IORING_SETUP_SQE128` also marks short commands as wide for the target
driver. Mixed width preserves the original command ABI. A wide submission
reserves two adjacent slots and pads at wrap with an internal NOP.
The NOP skips its success CQE. A failure CQE carries an internal cookie
and stays inside the driver.

- [x] With `--cfg charon_hazmat`, run
  `mixed_width_staging_keeps_all_bytes_and_filters_failed_padding`.
  Inspect a distinct 80-byte pattern across both SQ slots before and
  after wrap, and feed a failed padding CQE through driver dispatch.
  Done: Linux 7.3 and 6.1 x86_64, debug and release.
- [x] With `--cfg charon_hazmat`, run
  `uring_mixed_width_commands_keep_their_own_completions` on a kernel with
  the mixed-width opcode. The read-only socket command must return the
  datagram size. Exercise staged and eager submission, ring wrap and
  preserved 16-byte commands.
  Done: Linux 7.3 x86_64, which has the opcode, debug and release.
- [x] Run the same test on a kernel without the mixed-width opcode and
  confirm intact rejection. On a capable kernel, cancel or drain a wide
  command and confirm the attached buffer stays held through its CQE.
  Done: Linux 6.1 x86_64 rejects the wide command intact. On Linux 7.3
  x86_64 the test cancels its first wide command, which returns its
  buffer with its CQE, and leaves another queued for teardown to drain.
  Both in debug and release.

[Linux SQE layout](https://github.com/torvalds/linux/blob/master/include/uapi/linux/io_uring.h) ·
[Linux command lowering](https://github.com/torvalds/linux/blob/master/io_uring/uring_cmd.c)
