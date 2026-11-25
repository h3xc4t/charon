# macOS and FreeBSD backend follow-up

- The native [raw-control contract](options.md#raw-controls) is exercised on
  macOS and FreeBSD in debug, release and hazmat builds. The pool reports
  `RawFcntl` for safe queries even when blocking commands are refused. A
  registered `F_SETLKW` requires the blocking raw-control opt-in.
- FreeBSD's blocking pool runs `CopyFileRange` and uses it for file-to-file
  `Transfer`. Tests cover short counts, file positions, sparse data,
  refusal and the different UFS and ZFS effects at the file-size limit.
  See the [file-size contract](quirks.md#file-size).
- macOS and FreeBSD kqueue run one-shot `WatchVnode`. Independent
  registrations, descriptor lifetime, coalescing, cancellation, slot reuse
  and teardown are covered by native tests. See the
  [vnode contract](quirks.md#vnode-watches) for filesystem differences.
- FreeBSD signal tests cover thread-directed delivery, real-time numbers,
  queued values and ordering, and cancellation with a pending signal.
  See the [signal contract](quirks.md#signal-waits-and-other-threads-signal-masks).

[Native runs](native-runs.md) records commands and results. Track hosted CI,
DragonFly bring-up and outstanding native checks in the
[native verification PR](https://github.com/h3xc4t/charon/pull/42).
