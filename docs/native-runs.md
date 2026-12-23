# Native test runs

Run native tests on each kernel before claiming that a route works there.
Use the exact tested commit, record the toolchain and filesystem, and
choose the primary explicitly where the test harness supports it.

## FreeBSD VM

Needs `qemu-system-x86_64` with KVM, `xorriso` and an SSH client. Keep the VM
outside the repository.

1. Download `FreeBSD-<version>-RELEASE-amd64-BASIC-CLOUDINIT-zfs.qcow2.xz`
   and `CHECKSUM.SHA256` from
   `https://download.freebsd.org/releases/VM-IMAGES/<version>-RELEASE/amd64/Latest/`.
   Check the image with `sha256sum -c`, decompress it, then
   `qemu-img resize root.qcow2 40G`.
2. Create a second disk for UFS: `qemu-img create -f qcow2 ufs.qcow2 8G`.
3. Make a throwaway key (`ssh-keygen -t ed25519 -N '' -f vmkey`). Build a
   NoCloud seed (`xorriso -as mkisofs -o seed.iso -V cidata -J -r seed`) whose
   `user-data` installs `vmkey.pub` for root and enables `sshd` from `runcmd`,
   and whose `meta-data` names an `instance-id`.
4. Boot:

   ```sh
   qemu-system-x86_64 -enable-kvm -cpu host -smp 16 -m 16G -nographic \
     -drive file=root.qcow2,if=virtio -drive file=ufs.qcow2,if=virtio \
     -drive file=seed.iso,media=cdrom \
     -netdev user,id=n0,hostfwd=tcp:127.0.0.1:2251-:22 \
     -device virtio-net-pci,netdev=n0
   ```

5. In the guest, as root: partition and format the second disk
   (`gpart create -s gpt vtbd1`, `gpart add -t freebsd-ufs vtbd1`,
   `newfs -U /dev/vtbd1p1`), mount it on `/ufs`, and create
   `/ufs/tmp` and `/zfs-tmp` with mode `1777`. Install `git` with `pkg` and
   Rust with `rustup`, which ships a FreeBSD host toolchain for the MSRV.
6. Build from a known commit, not a copy of a working tree: on the host,
   `git bundle create charon.bundle <branch>`; in the guest,
   `git clone -b <branch> charon.bundle charon`.
7. Run the suite once per filesystem and profile. `TMPDIR` picks the
   filesystem; `tests/process/portable/limits.rs` detects UFS from it:

   ```sh
   for fs in /ufs/tmp /zfs-tmp; do
     TMPDIR=$fs cargo test --no-fail-fast
     TMPDIR=$fs cargo test --no-fail-fast --release
   done
   cargo --config "target.'cfg(all())'.rustflags=['--cfg=charon_hazmat']" \
     test --lib -- raw_fcntl hazmat
   ```

   The engine tests run each case on kqueue with the pool and on pool-only.
   The `limits`, `sigterm` and `sigpipe` binaries run as part of
   `cargo test`.

### Apple Silicon host

Boot a FreeBSD arm64 cloud image with Lima and its VZ driver. The default
ZFS image supplies a ZFS fixture at `/tmp`. To add UFS inside the guest,
create a scratch `mdconfig -a -t swap -s 2g` disk, format that new device
with `newfs -U`, mount it separately and create a writable temporary
directory on it. Run Cargo as an unprivileged user with `TMPDIR` set to
each fixture. Unmount and detach the scratch disk after use.

When the packaged Rust is below the MSRV, install the official arm64
FreeBSD `rustc`, `rust-std` and `cargo` distributions into a user prefix.
Verify each archive against its published SHA-256 and run its installer
with Bash. Add the prefix's `bin` to `PATH` and confirm `rustc -vV`
reports a FreeBSD host.
[Official Rust distributions](https://static.rust-lang.org/dist/channel-rust-1.100.0.toml)

## NetBSD VM

Needs `qemu-system-x86_64` with KVM and an SSH client. Keep the VM outside
the repository.

1. Download `NetBSD-<version>-amd64-live.img.gz` and its `SHA512` from
   `https://cdn.netbsd.org/pub/NetBSD/images/<version>/`, verify it,
   convert it to qcow2 and grow it by 2 GiB; the root file system grows to
   fill the disk on first boot. Add an empty 40 GiB qcow2 work disk.
2. Boot with both disks on virtio, user networking forwarding a local
   port to 22, and the serial port on a Unix socket. The boot menu shows on
   VGA: choose "Drop to boot prompt", type `consdev com0`, then `boot` on
   the serial console. Log in as root (no password on the live image).
3. Install an SSH key for root; `sshd` already runs. Partition the work
   disk (`gpt create ld1`, `gpt add -t ffs ld1`), `newfs -O2` its wedge and
   mount it with `log` at `/work`.
4. Install Rust with `rustup-init` for `x86_64-unknown-netbsd`, fetched
   with `ftp`, into `/work` (`RUSTUP_HOME`, `CARGO_HOME`,
   `CARGO_TARGET_DIR`), at the MSRV.
5. Copy the tracked tree (`git ls-files -z | tar --null -T - -cz`) and run
   `cargo test --locked` and `cargo test --locked --release`. The engine
   tests run each case on kqueue with the pool and on pool-only.

## OpenBSD VM

OpenBSD packages Rust below the MSRV (1.99.1 in snapshots), so this run
checks the code, not the declared `rust-version`.

1. Download `install<NN>.img` and `SHA256` from
   `https://cdn.openbsd.org/pub/OpenBSD/snapshots/amd64/`, verify it, and
   boot it beside an empty 60 GiB qcow2 root disk with the serial port on
   a Unix socket. At the `boot>` prompt type `set tty com0`, then `boot`.
2. Install to the qcow2 disk with the auto layout, sets from the install
   image, `sshd` on and root login allowed. Boot the installed system and
   add an SSH key for root over the serial console.
3. `pkg_add rust git`, copy the tracked tree to `/home` (the largest
   partition) and run `cargo test --locked --ignore-rust-version` in both
   profiles with `CARGO_HOME` and `TMPDIR` under `/home`.

## DragonFly BSD VM

DragonFly packages Rust 1.98.1, which lacks the stable
`box_vec_non_null` API; the run enables it with `RUSTC_BOOTSTRAP=1` and a
`RUSTC_WRAPPER` that adds `-Zcrate-attr=feature(box_vec_non_null)` to
charon's own crates only. It checks the code, not the MSRV.

1. Download `dfly-x86_64-<version>_REL.img.bz2`, check it against
   `md5.txt`, and boot it (snapshot) beside an empty qcow2 work disk.
2. Log in as root on the VGA console, run `dhclient vtnet0`, add an SSH
   key and start `sshd`. The live root shell is `csh`; wrap commands in
   `sh -c`.
3. `newfs_hammer2 -L WORK` the work disk, mount it at `/work`, copy
   `/usr/local` there and null-mount it back, then
   `pkg install rust git openssl` and `pkg upgrade -f curl libssh2`.
4. Copy the tracked tree and run `cargo test --locked
   --ignore-rust-version` in both profiles with `CARGO_HOME` and `TMPDIR`
   under `/work`.

## illumos VM

OmniOS publishes a cloud image with cloud-init, so no installer runs.

1. Download `omnios-<release>.cloud.qcow2` and its `.sha256` from
   `https://downloads.omnios.org/media/stable/`, verify it, convert it to
   a new qcow2 and grow that to 60 GiB; the root pool grows on boot.
2. Write a NoCloud seed (`meta-data`, and `user-data` with
   `disable_root: false` and an `ssh_authorized_keys` entry), pack it with
   `mkisofs -V cidata`, and boot both with a host port forwarded to 22.
3. `pkg install build-essential`, then install the MSRV with `rustup`
   (`x86_64-unknown-illumos` has host tools). The system `tar` reads no
   gzip; unpack with `gzip -dc | tar xf -`.
4. Run `cargo clippy --all-targets` and `cargo test` in both profiles.

## macOS

Run on the host with an APFS `TMPDIR`. The suite exercises both kqueue
with the pool and pool-only. Use the same commands as for FreeBSD. To
check revocation, arm an `ATTRIB` watch on a file in a disposable APFS
disk image and force-detach that image after the watch is accepted. The
watch should complete once with `REVOKE`.

## Windows

Run on Windows with writable NTFS and FAT scratch directories for buffered
device control (`FSCTL_GET_COMPRESSION`), setting `CHARON_TEST_NTFS_DIR` and
`CHARON_TEST_NO_COMPRESSION_DIR`, in both debug and release:

```powershell
$cfg = "target.'cfg(all())'.rustflags=['--cfg=charon_hazmat']"
cargo --config $cfg test --locked --test windows_device_control
cargo --config $cfg test --locked --test windows_device_control -- --ignored
cargo --config $cfg test --locked --lib buffered_control_pending_slot
```

## Recorded runs

| Rust source commit | Kernel and architecture | Filesystems | Results |
| --- | --- | --- | --- |
| feature/plan-compression working implementation | macOS ARM64 host, Rust 1.100.1 | APFS | Debug `--lib` passed 539 default tests, 544 with `compression`, 544 with `checksum`, and 577 with `compression,checksum,crypto,rayon,tokio,async-io`; release `--lib` passed 539 default tests and 577 with the combined feature set. Combined `check-targets`, formatting, Clippy feature gates, release build, feature docs, nightly doctests (102 tests), and dependency deny checks passed. The 102-nightly-doctest result is for `compression,checksum,crypto`. A macOS release file-lock test hit `Resource temporarily unavailable` once; its exact rerun passed, and the subsequent full release rerun passed. New Kani harnesses: `compression_config_level_bounds_are_exact`, `decompression_config_caps_never_overflow_and_validate_bounds`, `compression_negative_control_panics_on_zero_cap`, `checksum_width_matches_algorithm`, `checksum_negative_control_panics_on_impossible_width`, plus crypto TLS13/header, nonce, hash, HPKE and negative-control harnesses. |
| #77 (`feature/plan-route-sockets` head) | Ubuntu 24.04 ARM64, Linux 6.8.0-155, Rust 1.100.0; FreeBSD 15.2-RELEASE ARM64, Rust 1.100.1; macOS 27.3 ARM64 host, Rust 1.100.1 | ext4, UFS, APFS | Linux: native Clippy and `doc` clean; debug and release each passed 10/10 `route` (`AF_NETLINK` `Datagram`/`Raw`, `BlockingPool` bind, `local_address`, `Connect`/`Send`/`Recv` `RTM_GETLINK` multipart dumps, unprivileged `RTM_NEWLINK` `PermissionDenied`, stream/`SendZeroCopy` refusals, cancel/teardown/mode restore, and unit tests; 1 memfd_secret ignored) and both full `--lib` suites (737 total tests). FreeBSD: native Clippy clean; debug and release each passed 8/8 `route` (`AF_ROUTE` `All`/`Ipv4`, loopback `RTM_GET` + notification filtering, invalid-type/mutation refusals, cancel/teardown/mode restore, and unit tests) and both full `--lib` suites (548 total tests). macOS host: full `AGENTS.md` gates passed (`route` 8/8 in both profiles, Miri up to 237 tests, loom 6/6, Kani `route_records_terminate_within_cap` + `route_negative_control_panics_on_impossible_invariant`, cross-target Clippy across all 8 targets). |
| #76 (`feature/plan-vm-sockets` head) | Ubuntu 24.04 ARM64, Linux 6.8.0-155 (`vsock_loopback`), Rust 1.100.0; macOS 27.3 ARM64 host, Rust 1.100.1 | ext4, APFS | Linux: native Clippy clean; debug and release each passed 712 library tests (19 ignored) plus all 5 `vsock` tests (`-- --include-ignored`, covering `SocketDomain::Vsock` creation, `Inline` bind/listen on `(CID_LOCAL, PORT_ANY)`, io_uring/epoll/pool connect & accept round trips, local/peer naming, datagram `ENODEV` and family/unbound refusals, and duplicate blocking-mode restoration). macOS host: full `AGENTS.md` gates passed (`630` debug/release tests, `vsock` creation took the `ENODEV` path outside a Virtualization.framework guest, Miri 225/226/234/235). |
| #54 (`3675afb`) | Redox 0.5.12 x86-64 (kernel `158bc616967e391fb026dc4b2390382b20b7f374`, server image 2026-12-18 build 620, QEMU TCG on Apple Silicon), Rust 1.100.1 cross-built with December 19 relibc SDK | RedoxFS | Debug and release each passed 246 library tests with `--test-threads=1`, covering the `/scheme/event` readiness primary, shared engine and task readiness suites, remote/pool wakeups, cancellation, exhaustion, descriptor errors, symlink failure effects, scoped teardown and Unix/TCP stream EOF. One release run under concurrent host load hit the known TCG monotonic-clock assertion in `timers::tests::fires_in_deadline_order_and_skips_cancelled` (`wait <= 20ms`); the quiet re-run passed. |
| #54 (`a8b2b8f`) | Redox 0.5.12 x86-64 (kernel `158bc616967e391fb026dc4b2390382b20b7f374`, server image 2026-12-18 build 620, QEMU TCG on Apple Silicon), Rust 1.100.1 cross-built with December 19 relibc SDK | RedoxFS | Debug and release each passed 224 library tests with `--test-threads=1`, including scalar offsets, namespace paths, invalid direct I/O and `/scheme/event` pipe/socket readability and removal. One parallel debug run failed the existing zero-delay timer-order test; an earlier parallel run passed in each profile. Native clock behavior under SMP TCG remains to investigate. The previous kernel 0.4.1 guest could not start binaries linked against the new relibc. |
| `39a62e0` (#51), `706e85e` (#52) | macOS 27.3 (26C62), arm64, Rust 1.100.1 | APFS | Both commits passed 463 library, 12 integration, and 81 doc tests plus the standalone binaries in each profile. All seven AIO tests at #51 passed 20 runs per profile with the backend active. |
| `9a829bc` | macOS 27.2.1 (26B131), arm64, Rust 1.100.0 | APFS | Debug and release each passed 353 library, 12 integration and 77 doc tests plus the standalone binaries. Focused raw-control and hazmat tests passed in both profiles. APFS forced-detach delivered `REVOKE` to the engine. |
| `9a829bc` | FreeBSD 15.1-RELEASE-p7, arm64 (Lima/VZ), Rust 1.100.0, ZFS 2.4.2 | UFS, ZFS | Each filesystem passed 359 library, 12 integration and 77 doc tests, the standalone binaries, and focused hazmat tests in both profiles. Native Clippy passed. |
| `0c40574` implementation | FreeBSD 15.1-RELEASE-p7, amd64 (KVM), ZFS 2.4.2 | UFS, ZFS | Debug and release each passed 358 library, 12 integration and 77 doc tests on both filesystems. Vnode tests passed 20 repeats on UFS. Forced unmount was probed on both filesystems. |
| `9a829bc` | Linux 6.8.0-147-generic, arm64, Rust 1.100.0 | ext4 | Debug and release each passed 492 library, 12 integration and 77 doc tests plus the standalone binaries. |
| PR #23 / #44 baseline | Windows Server 2025 Standard Evaluation 10.0.26100 x64, Rust 1.100.0 MSVC | NTFS, FAT32 | Debug and release each passed 237 library tests (1 resolver fixture ignored), `windows_device_control`, TCP/UDP setup and IOCP baseline, and native Clippy. |
| PR #23 / #25 baseline | Windows 11 Pro ARM64 build 26200, Rust 1.100.0 MSVC | NTFS | Debug and release each passed 237 library tests (1 storage fixture ignored), IOCP `WSASendMsg`/`WSARecvMsg`, and IOCP pair port-move/rollback tests. |
| PR #39 head | OpenBSD 8.0 snapshot (GENERIC.MP #191), amd64 (KVM), Rust 1.99.1 with `--ignore-rust-version` | FFS | Debug and release each passed 412 library tests (10 ignored: blocking internet socket mode tests), 12 integration and 81 doc tests plus the standalone binaries, including the UDP message tests. |
| PR #39 head | DragonFly 6.4.2-RELEASE, amd64 (KVM), Rust 1.98.1 with `box_vec_non_null` enabled | HAMMER2 | Debug and release each passed 417 library, 12 integration and 81 doc tests plus the standalone binaries; descriptor-limit tests skip (lowered `RLIMIT_NOFILE` is not applied). About one library run in five failed one test. At the #53 head, `a_refused_connect_fails` is fixed (it raced other tests for a freed port), and `kqueue_file_mapping_round_trip` still fails in about one release run in five: the unmap's fixed-replacement `mmap` returns `ENOMEM` under the parallel suite. |
| illumos build fix (`47efd3f`) | OmniOS r151060 (illumos `513bc64de92`), amd64 (KVM), Rust 1.100.1 | ZFS | Build and Clippy clean. Debug and release each passed 210 library tests (engine tests need a primary driver and are not built), 91 of 93 doc tests and the standalone binaries. Two pipe doctests (`README.md` example, `src/lib.rs` line 30) fail with `Unsupported`: the pool declines pipes and no readiness driver exists yet. |
| PR #39 head | NetBSD 11.1 (GENERIC), amd64 (KVM), Rust 1.100.1 | FFS (WAPBL) | Debug and release each passed 418 library tests (10 ignored: blocking internet socket mode tests), 12 integration and 81 doc tests plus the standalone binaries. |
| PR #68 head (`730da23`) | Ubuntu 24.04 arm64, Linux 6.8 (virtio, software timestamping only); FreeBSD 15.2; OpenBSD 8.0 snapshot (Rust 1.98.1 compatibility mode); Windows 11 arm64 | ext4, UFS, FFS, NTFS | Linux: debug and release each passed 668 library (4 ignored; `mem_advise_rejects_more_than_u32_bytes` skipped, the 4 GiB guest cannot map more), 12 integration and 81 doc tests, including the io_uring and epoll error-queue transmit timestamps; `quic` clippy, doc and check clean, its tests fail only that `mem_advise` case; Kani `control_record_progress_and_bounds`, `send_record_bounds` and `linux_rights_record_cannot_cross_control_bounds` verified. FreeBSD: 505 library, 12 integration and 81 doc tests in both profiles. OpenBSD: 451 library tests (10 ignored) in both profiles. Windows: 350 library (1 ignored), 11 integration and 81 doc tests in both profiles, including the hop limit and traffic class receive. |
| #68 (`99e2bc9`, `07c2cbe`, `3014566`) | Ubuntu 24.04 ARM64, Linux 6.8.0-151, Rust 1.100.0; Windows 11 ARM64 build 26200; NetBSD 11.1 (GENERIC), amd64, Rust 1.100.1; macOS ARM64 | ext4, NTFS, FFS (WAPBL), APFS | Linux: temporary 4 GiB swap enabled the oversized anonymous-map test. Both default profiles passed 669 library tests (4 ignored), 12 integration and 81 doc tests; QUIC debug passed 682 library tests (4 ignored). Software ETF on an isolated veth pair passed on io_uring and epoll in both profiles at `07c2cbe`, four scheduled datagrams, no timing overlimits. Windows VirtIO returned `ERROR_NOT_SUPPORTED` (50) for both supported and active interface timestamp capability queries. NetBSD: 40 focused message, handle, option and Unix-domain library tests passed in both profiles at `99e2bc9`. macOS at `3014566`: all AGENTS.md gates passed (590 debug/release tests, 93 nightly doctests, 6 loom, 218 Miri, `check-targets`, `+1.100`, `doc`, `deny`, `publish --dry-run`, feature/hazmat checks) and full `cargo kani --lib` verified 92 of 92 harnesses. |
| #69 (`feature/plan-bsd-readiness`) | FreeBSD 15.2-RELEASE arm64 (HVF), Rust 1.100.1; OpenBSD 8.0 arm64 (HVF), Rust 1.98.1 compat; NetBSD 11.1 amd64 (TCG), Rust 1.100.1; DragonFly 6.4.2 amd64 (TCG), Rust 1.98.1 compat; macOS arm64, Rust 1.100 | UFS, FFS, HAMMER2, APFS | FreeBSD: native Clippy clean; debug and release each passed 513 library, 12 integration and 81 doc tests. OpenBSD (Rust 1.98.1 `--ignore-rust-version`, `box_vec_non_null`, `ulimit -d` raised for release LTO): debug and release each passed 472 library (10 ignored), 12 integration and 81 doc tests. NetBSD: native Clippy clean; debug and release each passed all 22 focused `SCM_RIGHTS`, notifier, shared-worker, identity, mode-restore, fd-count and simultaneous-engine tests. DragonFly (Rust 1.98.1 compat): debug and release each passed all 22 focused tests. macOS: all AGENTS.md gates passed (599 debug/release tests, 93 nightly doctests, 6 loom, 218 Miri, `check-targets`, `+1.100`, `doc`, `deny`, `publish --dry-run`, feature/hazmat checks). |
| #57 (`feature/plan-kernel-aio-follow-ups`) | FreeBSD 15.2-RELEASE arm64 (HVF), Rust 1.100.1; NetBSD 11.1 amd64 (TCG), Rust 1.100.1; macOS 27.3 arm64, Rust 1.100 | UFS, FFS, APFS | FreeBSD: native Clippy clean; debug and release each passed 11/11 `kernel_aio` tests (scalar, vectored `aio_readv`/`aio_writev` including `MAX_IOV`, declines, cancel, capacity, simultaneous engines). NetBSD: native Clippy clean; debug and release each passed 12/12 `kernel_aio` tests (scalar AIO, vectored pool decline, capacity, simultaneous engines, signal claim). macOS: all AGENTS.md gates passed (605 debug/release tests, 93 nightly doctests, 6 loom, 218 Miri with 0 warnings, `check-targets`, `+1.100`, `doc`, `deny`, `publish --dry-run`, 534 `crypto,rayon`, 7 `tokio,async-io`, 6 `charon_hazmat`), including 13/13 `kernel_aio` tests covering `aio_readv`/`aio_writev` and forced `SIGEV_SIGNAL` fallback. |
| #70 (`feature/plan-ioring-followups`) | Windows 11 Pro 25H2 arm64 (10.0.26200, HVF, QEMU NVMe, IoRing v4), Rust 1.100.0 MSVC; macOS 27.3 arm64, Rust 1.100 | NTFS, APFS | Windows: native Clippy clean; debug and release each passed 24/24 `ioring` and `coexistence` tests, plus 44/44 `ioring`, `rio`, `coexistence` and `slab` tests covering `BuildIoRingRegisterBuffers` / `IORING_REF_REGISTERED` lowering (`Read`, `Write`, `ReadDirect`, `WriteDirect`), table replacement, in-flight and table-full refusal before submission, EOF, queue exhaustion, cancellation and teardown. Storage-only direct event wait vs IOCP thread-pool wait vs IOCP measured on virtualised NVMe. macOS: all AGENTS.md gates passed (605 debug/release tests, 93 nightly doctests, 6 loom, 218 Miri with 0 warnings, `check-targets`, `+1.100`, `doc`, `deny`, `publish --dry-run`, 534 `crypto,rayon`, 7 `tokio,async-io`, 6 `charon_hazmat`). |
| #71 (`feature/plan-rio-followups`) | Windows 11 Pro 25H2 arm64 (10.0.26200, HVF), Rust 1.100.0 MSVC; macOS 27.3 arm64, Rust 1.100 | NTFS, APFS | Windows: native Clippy clean; debug and release each passed 34/34 `rio`, `coexistence` and `coverage` tests covering flagged `AcceptEx` handoff into `register_for_rio`, `Config::rio_queue_depth`, disjoint slices and separate slab registrations preserving registration-wide send exclusion, `RIOSendEx`/`RIOReceiveEx` UDP messages (`IP_PKTINFO`, empty/truncated `WSAEMSGSIZE` + `MSG_TRUNC` datagrams, family/multi-slice/unregistered/`RecvZeroCopy` refusals, queue saturation, socket-close cancel and pending teardown), and `win-rio` inventory sync. macOS: all AGENTS.md gates passed (605 debug/release tests, 93 nightly doctests, 6 loom, 218 Miri with 0 warnings, `check-targets`, `+1.100`, `doc`, `deny`, `publish --dry-run`, 534 `crypto,rayon`, 7 `tokio,async-io`, 6 `charon_hazmat`). |
| #72 (`feature/plan-secondary-wake-keys`) | Windows 11 Pro 25H2 arm64 (10.0.26200, HVF), Rust 1.100.0 MSVC; macOS 27.3 arm64, Rust 1.100 | NTFS, APFS | Windows: baseline vs dedicated `IORING_KEY`/`RIO_KEY` measured (500 rounds, release): idle IOCP dropped 500 -> 0 empty IoRing & RIO polls (3705 -> 2445 µs); IoRing with held RIO recv dropped 500 -> 0 empty RIO polls and 500 -> 0 `WSAEALREADY` `RIONotify` calls (5313 -> 10614 µs as cached NTFS reads now wait for the IoRing thread-pool `IORING_KEY` packet); RIO-only dropped 500 -> 0 empty IoRing polls (3017 -> 2839 µs); mixed dropped empty polls to 0 with 0 `WSAEALREADY`. Native Clippy clean; debug and release each passed 75/75 `coexistence`, `iocp`, `ioring`, `rio` and `task_readiness` tests. macOS: all AGENTS.md gates passed (605 debug/release tests, 93 nightly doctests, 6 loom, 218 Miri with 0 warnings, `check-targets`, `+1.100`, `doc`, `deny`, `publish --dry-run`, 534 `crypto,rayon`, 7 `tokio,async-io`, 6 `charon_hazmat`). |
| PR #73 head | Windows 11 arm64 build 26200; FreeBSD 15.2; Ubuntu 24.04 arm64, Linux 6.8; macOS 27.3 arm64 | NTFS, UFS, ext4, APFS | Windows: placeholder probe, then debug and release each passed 371 library (1 ignored), 11 integration and 81 doc tests, including `windows_placeholder_reservations_split_commit_and_map`. FreeBSD: 517 library, 12 integration and 81 doc tests in both profiles, and `wired_view_at_limit`. Linux: 671 library (5 ignored), 12 integration and 81 doc tests in both profiles, `mem_advise_rejects_more_than_u32_bytes` included. macOS: every gate, `wired_view_at_limit`, and all 92 Kani harnesses. |
| `c9d7fa2` (#74) | Ubuntu 24.04 ARM64, Linux 6.8, Rust 1.100.0; FreeBSD 15.2 ARM64, Rust 1.100.1; macOS 27.3 ARM64 | memfd/tmpfs, ext4, UFS, APFS | Linux: 677 library tests (5 ignored), 12 integration and 81 doc tests in both profiles, including all 10 sparse tests and the rights-cleanup regressions. Temporary 4 GiB swap enabled the oversized anonymous-map test. QUIC passed 690 library tests (5 ignored) in both profiles. FreeBSD: 517 library, 12 integration and 81 doc tests, and 530 QUIC library tests in each profile. macOS: 508 library, 12 integration and 81 doc tests in each profile, all feature gates, 6 loom tests, Miri (218 default, 219 rayon, 227 crypto, 228 combined). Cross-target Clippy and the release/package gates passed. All 93 Kani harnesses passed. The new sparse disjoint-span proof also failed under its neighbouring-granule overwrite negative control. |
| #111 (`622e99a` + verification commit) | Linux 6.8.0-155 arm64, Rust 1.100.0; FreeBSD 15.2 arm64, Rust 1.100.1; Windows 11 arm64 (10.0.26200), Rust 1.100.0 MSVC; OmniOS r151060 (`513bc64de92`) amd64, Rust 1.100.1; macOS 27.3 (`26C62`) arm64, Rust 1.100.1 | ext4, UFS, NTFS, ZFS, APFS | Linux: Clippy clean; debug and release each passed 709 library (15 ignored), 12 integration and 84 doc tests; ignored `buf::`, `slab::` and secret-pin refusal passed 8/9 in both profiles (`hugetlb_positive_exact_sizes` could not reserve a 1 GiB page, `OutOfMemory` errno 12; hugepages restored to 0/0; `IOMMU_IOAS_MAP_FILE` refused with errno 25). FreeBSD: Clippy clean; debug and release each passed 537 library (4 ignored), 12 integration and 84 doc tests; ignored memfd/slab/netmap passed 4/4 in both profiles (giant page refused `OutOfMemory` errno 12). Windows: Clippy clean; debug and release each passed 391 library (5 ignored), 11 integration and 84 doc tests (base section, invalid AWE/section sizes, NUMA preference, 11 IoRing tests; `SeLockMemoryPrivilege` unassigned so 4 privileged fixtures skipped). illumos: Clippy clean; debug and release each passed 222 library (2 ignored); ignored `buf::sysv` ISM and DISM passed 2/2 in both profiles. macOS: `fmt`, `clippy`, `check-targets`, `+1.100`, `doc`, `build --release`, `deny`, 627 debug/release tests (3 ignored), 96 nightly doctests, 6 loom, ignored `buf::apple` 3/3 (incl. Metal GPU fill) and `slab::tests::macos` 1/1 in both profiles, features (`rayon` 534, `crypto` 542, `crypto,rayon` 549, `tokio,async-io` 7, `charon_hazmat` 6), Miri (223 default, 232 `crypto`, 224 `rayon`, 233 `crypto,rayon`), and `cargo kani --lib` verified 96 of 96 harnesses. |
| #111 review fixes (`af1e164`) | Linux 6.8.0-155 arm64, Rust 1.100.0; FreeBSD 15.2 arm64, Rust 1.100.1; Windows 11 arm64 (10.0.26200), Rust 1.100.0 MSVC; OmniOS r151060 amd64, Rust 1.100.1; macOS 27.3 arm64 host | ext4, UFS, NTFS, ZFS, APFS | Linux: debug and release each passed 709 library (16 ignored), 12 integration and 84 doc tests; ignored `numa_node_zero_is_reported_by_the_backing` and `numa_huge_pages_are_exact_or_out_of_memory` (node 0, 2 free 2 MiB pages, success path) passed in both profiles; `hugetlb_positive_exact_sizes` again could not reserve a 1 GiB page (`OutOfMemory`, os code 12); hugepages restored to 0. FreeBSD: debug and release each passed 537 library (5 ignored), 12 integration and 84 doc tests; ignored `slab::tests::freebsd` passed 3/3 in both profiles, including `freebsd_largepage_slab_is_not_inherited`. Windows: debug and release each passed 391 library (5 ignored), 11 integration and 84 doc tests. illumos: debug and release each passed 222 library (2 ignored), 12 integration and 84 doc tests; ignored `buf::sysv` 2/2 in both profiles. macOS host: `fmt`, `clippy`, `check-targets`, `test` and `test --release`, `build --release`, `doc`, nightly doctests, `+1.100`, Miri, `deny`, and `rayon`/`crypto`/`crypto,rayon` Clippy and library tests. Kani not re-run: no harness covers the changed code. The node-shortage `OutOfMemory` path needs a multi-node host. |
| #38 event ports | OmniOS r151060 (illumos `513bc64de92`) amd64 (QEMU TCG), Rust 1.100.1; macOS 27.3 arm64 host | ZFS, APFS | illumos: native Clippy (`--all-targets -D warnings`) clean; debug and release each passed 252 library (2 ignored), 12 integration and 84 doc tests, including the shared engine suite on event ports and the pool, the task-readiness tests and the 14 `engine::illumos_tests` (non-blocking-only routing, re-association after a stolen event, pipe hangup and `SHUT_WR` EOF, no stale event after cancel, `Busy` at capacity, teardown, remote wake, vectored read and write, pipe and connected-socket transfers, send round trip, accept/connect with blocking-mode restore, refused connect). `fstat` gave distinct inodes to IPv4, IPv6 and Unix-domain sockets and one inode per duplicate. One-shot `/dev/poll` measured 0.76 (64 pipes) and 0.96 (8 pipes) of event ports per event under TCG (inconclusive; KVM/hardware deferred to #42). macOS host: `fmt`, `clippy`, `check-targets`, illumos (default and `--all-features`) and Solaris cross Clippy (0 warnings after gating `LockMode` in `lock_file`), `test` and `test --release`, `tokio,async-io` `task_readiness_tests`, `build --release`, `doc`, nightly doctests, `+1.100`, Miri, loom, `deny`, `publish --dry-run`, `rayon`/`crypto`/`crypto,rayon` Clippy and library tests, and `charon_hazmat` Clippy, `check-targets` and `raw_fcntl`/`hazmat` tests. Kani not re-run: no harness covers the changed code. |
| #81 (`9da065d`), #121 (`e7a7341`) | macOS 27.3 ARM64, Linux 6.8.0-155 ARM64, FreeBSD 15.2 ARM64, Windows 11 ARM64 | APFS, ext4, UFS, NTFS | QUIC native Clippy passed on all four targets. Debug and release library runs passed on macOS (585, 4 ignored), FreeBSD (581, 6 ignored), and Windows (434, 5 ignored). Linux focused QUIC passed 13/13 in both profiles; the full suites had one existing CAN name failure reproduced on main. #121 corrects `SO_PROTOCOL == 0` and protocol-specific address lengths; full Linux QUIC-feature suites then passed 770 tests (20 ignored) per profile, with x86_64 cross-target Clippy clean. |
| #81 (`e5749cb`) | x86_64 Linux target under macOS-hosted Miri | interpreted | Isolated ML-KEM/HPKE round-trip passed. AArch64 Miri cannot interpret the dependency's mandatory NEON intrinsic; native AArch64 vectors passed. |
| #130 (`76e1566`) | macOS 27.3 arm64, Linux 6.8.0-155 arm64, Linux 7.3.9 x86_64, FreeBSD 15.2 arm64, Windows 11 ARM64 (10.0.26200), Windows Server 2025 x64 (26100, KVM guest with nested Hyper-V), FreeBSD 15.1 amd64 (guest of that Hyper-V) | APFS, ext4, UFS, NTFS | Strict Clippy with `quic` passed on every target. The `quic` library suite passed in debug and release on Linux arm64 and x86_64 (819, 27 ignored), FreeBSD arm64 (624, 7 ignored) and Windows ARM64 (454, 8 ignored). Windows Server passed debug (454, 8 ignored). In release the process aborted inside AWS-LC in 7 of at most 160 runs ([QUIC](quic.md#crypto-and-trust)); no test failed in the others. The nested FreeBSD guest passed 622 of 624: it runs as root, which exclusive terminal access does not bind, and a name lookup returned `TryAgain`, which passed on the networked arm64 guest. <br> A later commit adds only rustdoc and the Linux test `a_vsock_connect_is_ordered_but_not_linked`; it passed with the full library suite on Linux x86_64 in both profiles, and failed with the chain check removed. VM sockets over `vsock_loopback`: 8/8 in both profiles on both Linux kernels, and no failure in 600 parallel and 200 serial runs on 7.3.9, where 172 of 300 parallel runs failed before the driver handled `EALREADY`. Hyper-V sockets: 3/3 on Windows Server, including QUIC over loopback. The host and its FreeBSD guest connected both ways and echoed bytes; QUIC between two machines was not run. |
| #131 (`e2afb73`, later commits add a proof, a naming check and docs) | macOS 27.3 arm64, Linux 6.8.0-155 arm64, Linux 6.18.65 arm64 (Raspberry Pi 4 and 5), Linux 7.3.9 x86_64, FreeBSD 15.2 arm64, Windows 11 ARM64 (10.0.26200) | APFS, ext4, btrfs, UFS, NTFS | Strict Clippy with `quic` passed on every target. The `quic` library suite passed in debug and release on Linux 6.8 and 7.3.9 (822, 30 ignored), FreeBSD (626, 9 ignored) and Windows (456, 8 ignored). <br> The radios of the two Raspberry Pis, with temporary addresses, ran both halves of `a_bluetooth_link_carries_quic` over RFCOMM and L2CAP on io_uring and epoll: 6 of 6 debug and 4 of 4 release runs without pairing, and 1 debug run on a paired, encrypted link. L2CAP segments filled 672 bytes one way and 300 the other. `losing_the_adapter_ends_the_path` passed when an adapter went down and when the bond was revoked, and reconnected each time. In one RFCOMM run a peer whose link vanished silently was still waiting after 200 seconds. The controllers ran without their firmware patch. <br> The Linux 6.18 suite had 4 failures on the Pi 4, whose kernel has no huge pages, and 9 on the Pi 5, which also has 16 KiB pages. Seven of those nine were checked and fail on `main` too. On FreeBSD 15.1 amd64 with `ng_btsocket` loaded both sockets were created and named, and the carriers refused them without a peer. The FreeBSD 15.2 and Windows guests created no Bluetooth socket, so no carrier ran there. No BSD or Windows radio was available. NetBSD and DragonFlyBSD were type-checked only. |
| #156 (`f11c8c5`, a later commit adds this row) | macOS 27.3 arm64, Linux 6.8.0-155 arm64, Linux 6.18.65 arm64 (Raspberry Pi 4 and 5), Linux 7.3.9 x86_64, FreeBSD 15.2 arm64, Windows 11 ARM64 (10.0.26200) | APFS, ext4, btrfs, UFS, NTFS | The `quic` library suite passed in debug and release on every Linux host (823, 30 ignored) and FreeBSD (627, 9 ignored), and strict Clippy passed on each except the Pi 4, which ran the Pi 5's binaries. The Pi 5 has 16 KiB pages, the Pi 4 has 4 KiB: the 9 failures the Pi 5 had on `main` and the 4 the Pi 4 had are gone. Both Pi kernels lack transparent huge pages and hugetlb, so two huge-page tests and the `HugePage` and `NoHugePage` advice cases were skipped there. <br> Windows ran the commit before the last test change, which only touches Unix tests: 457 passed, 8 ignored. No kernel with 64 KiB pages was run. |
| #132 (`f73ac80`, a later commit adds this row) | macOS 27.3 arm64, Linux 6.8.0-155 arm64, Linux 6.18.65 arm64 (Raspberry Pi 5), Linux 7.3.9 x86_64, FreeBSD 15.2 arm64, Windows 11 ARM64 (10.0.26200) | APFS, ext4, btrfs, UFS, NTFS | Strict Clippy with `quic` and the `quic` library suite in debug and release passed on every target: Linux 833 (37 ignored), FreeBSD 628 (9 ignored), Windows 458 (8 ignored). <br> The 7 ignored CAN tests passed 12 of 12 times on both Linux 6.18.65, as root, and 7.3.9, in a user namespace: 3 debug and 3 release runs on a `vxcan` pair and as many on one `vcan`. They cross classical, FD and XL frames, and ISO-TP and J1939 on io_uring and epoll, lose a frame, reuse an identifier, take the interface down and shrink its MTU. An absent peer gave `ECOMM` on ISO-TP and `EHOSTUNREACH` on J1939, and the same socket then worked. <br> The NetBSD 11.1 GENERIC and Debian 12 cloud (6.1) kernels refuse `AF_CAN` sockets. No physical bus was used, and no kernel that has CAN without XL. |
| #133 (`200893b`, a later commit adds this row) | macOS 27.3 arm64, Linux 6.8.0-155 arm64, Linux 7.3.9 x86_64, FreeBSD 15.2 arm64, Windows 11 ARM64 (10.0.26200) | APFS, ext4, btrfs, UFS, NTFS | Strict Clippy with `quic` and the `quic` library suite in debug and release passed on every target: Linux 837 (44 ignored), macOS 619 (4 ignored), FreeBSD 628 (9 ignored), Windows 458 (8 ignored). <br> On Linux 6.8.0-155 the 7 ignored radio tests and `simulated_radio_datagram` passed 12 of 12 times as root, 6 debug and 6 release, on two `mac802154_hwsim` radios. They cross short, extended and mixed addresses, send one segment through io_uring and epoll, lose and repeat a frame, forge records, refuse other nodes and PANs, refuse to bind a short address outside the interface's PAN, and remove the interface. A write while the interface was down succeeded and the frame was lost. <br> 1200-byte pings crossed 6LoWPAN on the same radios between two network namespaces. No other local kernel has simulated radios, and no physical radio was used. |
| #134 (`177f6a6`, a later commit adds this row) | macOS 27.3 arm64, Linux 6.8.0-155 arm64, Linux 7.3.9 x86_64, FreeBSD 15.2 arm64, Windows 11 ARM64 (10.0.26200) | APFS, ext4, btrfs, UFS, NTFS | Strict Clippy with `quic` and the `quic` library suite in debug and release passed on every target: Linux 849 (57 ignored), macOS 619 (4 ignored), FreeBSD 628 (9 ignored), Windows 458 (8 ignored). macOS, FreeBSD and Windows ran `498e71e`, which differs only in a Linux test. <br> The 13 ignored TIPC and Netlink tests passed 3 debug and 3 release runs with one thread on each Linux kernel: as root on 6.8, and in an unprivileged user namespace on 7.3 with `tipc` loaded first. Two TIPC nodes were network namespaces on a veth pair, not two machines. <br> `descriptor_count_returns_to_baseline_across_cancellation_and_teardown` fails now and then on FreeBSD, on `main` in 2 of 80 runs. |
| #135 (`b19a6a5`, a later commit adds this row) | macOS 27.3 arm64, Linux 6.8.0-155 arm64, Linux 7.3.9 x86_64, FreeBSD 15.2 arm64, Windows 11 ARM64 (10.0.26200), NetBSD 11.1 x86_64, OpenBSD arm64 | APFS, ext4, btrfs, UFS, NTFS, FFS | Strict Clippy with `quic` and the `quic` library suite in debug and release passed on Linux 857 (63 ignored), FreeBSD 639 (17 ignored) and Windows 465 (8 ignored). macOS passed both suites and every local gate. The first debug run without features failed once in `waiting_pool_locks_a_registered_file_after_the_holder_releases_it`, a file-lock test this change does not touch, and passed in six more runs. <br> The ignored device tests passed in debug on an earlier build of this change: 6 on Linux 6.8 over a veth pair, 8 on FreeBSD over an epair and VALE ports, 4 each on NetBSD and OpenBSD over virtual pairs. On NetBSD and OpenBSD only the debug `quic` tests ran, 55 each, and UDP tests are ignored there. <br> The macOS BPF and NDRV devices compiled but carried no packet, because opening them needs root. No physical link was used. |
| #136 (`fcc0f9c`, a later commit adds this row) | macOS 27.3 arm64, Linux 6.8.0-155 arm64, Linux 7.3.9 x86_64, FreeBSD 15.2 arm64, Windows 11 ARM64 (10.0.26200), NetBSD 11.1 x86_64, OpenBSD arm64 | APFS, ext4, btrfs, UFS, NTFS, FFS | Strict Clippy with `quic` and the `quic` library suite in debug and release passed on Linux 860 (67 ignored), FreeBSD 642 (20 ignored) and Windows 467 (8 ignored). macOS passed both suites and every local gate. <br> The ignored tunnel tests passed in debug before the last documentation edits: 4 on each Linux kernel, three times on 6.8 as root and once on 7.3 in a user namespace, and 3 each on FreeBSD, NetBSD and OpenBSD as root. They cross two TUN interfaces through the host's IPv4 and IPv6 routing, and a TAP interface. The debug `quic` tests passed on NetBSD and OpenBSD, 58 each. <br> macOS `utun` compiled but carried no packet, because opening it needs root. |
| #137 (`981df9e`, a later commit adds this row) | macOS 27.3 arm64, Linux 6.8.0-155 arm64, Linux 7.3.9 x86_64, FreeBSD 15.2 arm64, FreeBSD 15.1 x86_64, Windows 11 ARM64 (10.0.26200) | APFS, ext4, btrfs, UFS, NTFS | Strict Clippy with `quic` and the `quic` library suite in debug and release passed on Linux 873 (69 ignored), FreeBSD 15.2 655 (21 ignored) and Windows 474 (8 ignored). macOS passed both suites and every local gate. The release suite on Linux 6.8 was built without LTO, because the 3.9 GB guest runs out of memory with it. <br> Each kind of queue carried a QUIC exchange between two processes and outlived a killed peer. An earlier build of this change also passed its 13 queue tests in debug on FreeBSD 15.1, the 2 ignored tests of low system limits on Linux 7.3 in a private IPC namespace, and the ignored test without `mqueuefs` on FreeBSD 15.1. |
| #138 (`300737b`, a later commit adds this row) | macOS 27.3 arm64, Linux 6.8.0-155 arm64, Linux 7.3.9 x86_64, FreeBSD 15.2 arm64, Windows 11 ARM64 (10.0.26200), NetBSD 11.1 x86_64, OpenBSD arm64 | APFS, ext4, btrfs, UFS, NTFS, FFS | Strict Clippy with `quic` and the `quic` library suite in debug and release passed on Linux 884 (69 ignored), FreeBSD 666 (21 ignored) and Windows 483 (8 ignored). macOS passed both suites and every local gate. The release suite on Linux 6.8 was built without LTO. <br> Two processes exchanged QUIC packets through one shared object, slept on each other's doorbells through 2000 bursts, and one outlived the other, on all seven systems. <br> The later commit also repairs the `quic` build on NetBSD and OpenBSD, which #137 broke. The debug `quic` tests then passed there, 62 each. |
| #139 (`90bae47`, a later commit adds this row) | Redox server 2026-12-18 x86_64 (QEMU TCG), macOS 27.3 arm64, Linux 6.8.0-155 arm64, Linux 7.3.9 x86_64, FreeBSD 15.2 arm64, Windows 11 ARM64 (10.0.26200), NetBSD 11.1 x86_64, OpenBSD arm64 | RedoxFS, APFS, ext4, btrfs, UFS, NTFS, FFS | On Redox the `quic` tests passed in debug and release, 49 each (5 ignored), as an unprivileged user with one test thread. They carry TLS and packets over pipes, Unix streams and IPv4 TCP, and through two mappings in one process. The ignored tests need UDP endpoints or shared memory between processes. The binaries were cross-built on macOS with Homebrew Clang. <br> Strict Clippy with `quic` and the `quic` library suite in debug and release passed on Linux 884 (69 ignored), FreeBSD 666 (21 ignored) and Windows 483 (8 ignored), and the debug `quic` tests on NetBSD and OpenBSD, 62 each. macOS passed both suites and every local gate. The release suite on Linux 6.8 was built without LTO. |
| #140 (`4ba4cad`, a later commit adds this row) | macOS 27.3 arm64, Linux 6.8.0-155 arm64, Linux 7.3.9 x86_64, FreeBSD 15.2 arm64, Windows 11 ARM64 (10.0.26200), NetBSD 11.1 x86_64, OpenBSD arm64 | APFS, ext4, btrfs, UFS, NTFS, FFS | QUIC crossed a pseudoterminal in raw mode with noise, an endless run and a cut frame before every packet, on every Unix system listed. Windows ran only the framing tests. No physical line was used. <br> Strict Clippy with `quic` and the `quic` library suite in debug and release passed on Linux 889 (69 ignored), FreeBSD 671 (21 ignored) and Windows 487 (8 ignored), and the debug `quic` tests on NetBSD and OpenBSD, 67 each. macOS passed both suites and every local gate. The release suite on Linux 6.8 was built without LTO. |
| #123 (`6d6cedb`, a later commit adds this row) | macOS 27.3 arm64, Linux 6.8.0-155 arm64, Linux 7.3.9 x86_64, FreeBSD 15.2 arm64, Windows 11 ARM64 (10.0.26200), NetBSD 11.1 x86_64, OpenBSD arm64 | APFS, ext4, btrfs, UFS, NTFS, FFS | The `spawn` test target passed in debug and release on every system listed, 10 tests each and 8 on Windows. <br> Strict Clippy with `quic` and the `quic` library suite in debug and release passed on Linux 894 (69 ignored), FreeBSD 676 (21 ignored) and Windows 494 (8 ignored). The default library suite passed in both profiles on NetBSD 535 and OpenBSD 508 (11 ignored each), OpenBSD with a patched copy for its older toolchain. macOS passed both suites and every local gate. An earlier version of the change passed 14 spawn tests on OmniOS. The release suite on Linux 6.8 was built without LTO. |
