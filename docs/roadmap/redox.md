# Redox OS target

Planned: build the pool-only engine for `x86_64-unknown-redox`, then
evaluate a readiness backend on Redox's `event:` scheme. Redox is not a
supported target today.

## Current state

`cargo clippy --all-targets --target x86_64-unknown-redox` fails with 32
errors (Rust 1.100, rustix 1.1):

| Gap | Where |
|---|---|
| rustix has no `openat`, `unlinkat`, `mkdirat`, `fdatasync` or `AtFlags` on Redox | `sys/unix.rs` path and sync operations |
| rustix has no `OFlags::NOCTTY`, `Errno::NOTSUP` or `SocketType::RDM` on Redox | open flags, error mapping, socket types |
| `libc` is not built for Redox | `sys/unix.rs` vectored and positioned calls, `sysconf` |
| No direct I/O open mode | `probe_direct`, `direct_open_flag` |

## Guest

The Redox server image (`redox_server_x86_64_<date>_harddrive.img.zst`
from `https://static.redox-os.org/img/x86_64/`, checked against
`SHA256SUM`) boots under QEMU with KVM and OVMF from an NVMe drive. The
bootloader waits for a key on the serial console; log in as `root`
(password `password`). The image has no Rust toolchain, so tests are
cross-built on the host and copied in.

## Implementation and acceptance

- [ ] Build the pool-only engine: call relibc through `libc` where rustix
  has no Redox binding, refuse `CacheMode::Direct`, and gate the socket
  types and error codes Redox lacks. Keep the default lints clean for the
  target.
- [ ] Link the library tests with the Redox cross toolchain, run them in
  the guest in both profiles and record the run in
  [native runs](../native-runs.md).
- [ ] Probe the `event:` scheme for pipe and socket readiness and decide
  whether a readiness driver is worth its own plan.

Update the affected architecture, coverage and quirks alongside the route.
Record native execution separately from cross-target checks.

[Architecture](../architecture.md) · [Coverage](../coverage.md)
