# Classify public operations and internal opcodes

## Implementation and acceptance

- [ ] Classify every pinned io_uring opcode, Windows overlapped API, IoRing and RIO entry, and kqueue filter. Record public operation, existing route, internal machinery, gated extension or absent/refused separately from submission eligibility.
- [ ] Keep NOPs, poll and epoll plumbing, timer removal, file and buffer registration, fixed descriptor installation, queue management, MsgRing wakeups and MemCopy lowering internal. Preserve diagnostic kinds and ticket cancellation.
- [ ] Generate the inventory from source. Fail on missing or duplicate dispositions and compare capability queries with actual admission, including WatchVnode and unsupported kinds.

Update the affected coverage and quirks with the implementation. Record native evidence in [the native checklist](../native-kernel-verification.md) separately from cross-target checks.
