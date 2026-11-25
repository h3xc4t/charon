# Linux and Windows verification plan

## Linux connect setup

`ConnectWithSetup` applies TCP nodelay and keepalive after a registered
socket connects. The engine retains the socket until setup ends. See the
[option catalogue](options.md#after-creation) for the failure contract.

- [ ] On io_uring and epoll, run `registered_connect_applies_setup_before_completion`,
  `connect_setup_refuses_unsupported_options_before_connect` and
  `connect_setup_failure_reports_the_live_connection` and
  `canceled_connect_setup_only_applies_on_success`.
- [ ] Run `graph_waits_for_connect_setup_before_starting_dependents`
  to check that setup failure prevents dependent graph nodes from starting.

## Windows name resolution

IOCP discards canceled results when it consumes the completion packet.
Winsock's optional cancel handle expires at callback entry. The engine
keeps the lookup record until the packet arrives and frees the result list
before returning a terminal event.

- [ ] Run `canceled_lookup_cannot_discard_another_slots_result` on Windows.
- [ ] With a controlled resolver, exercise synchronous return, a delayed
  callback, a callback already queued when cancellation arrives, a timeout
  and scope teardown with work pending. Check one terminal event per lookup,
  slot reuse and empty canceled output.

[Microsoft lookup contract](https://learn.microsoft.com/en-us/windows/win32/api/ws2tcpip/nf-ws2tcpip-getaddrinfoexw)

## Linux mixed-width raw commands

The hazmat constructor `uring_cmd128` uses `IORING_OP_URING_CMD128` when a
mixed-width ring and the opcode are available. Ring-wide
`IORING_SETUP_SQE128` also marks short commands as wide for the target
driver. Mixed width preserves the original command ABI. A wide submission
reserves two adjacent slots and pads at wrap with a completion-free NOP.

- [ ] With `--cfg charon_hazmat`, run
  `uring_mixed_width_commands_keep_their_own_completions` on a kernel with
  the mixed-width opcode. The read-only socket command must return the
  datagram size. Exercise staged and eager submission, ring wrap and
  preserved 16-byte commands.
- [ ] Run the same test on a kernel without the mixed-width opcode and
  confirm intact rejection. On a capable kernel, cancel or drain a wide
  command and confirm the attached buffer stays held through its CQE.

[Linux SQE layout](https://github.com/torvalds/linux/blob/master/include/uapi/linux/io_uring.h) ·
[Linux command lowering](https://github.com/torvalds/linux/blob/master/io_uring/uring_cmd.c)
