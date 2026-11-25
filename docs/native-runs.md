# Native test runs

Hosted CI runs the suite on Linux and Apple Silicon and type-checks the other
targets. This page describes how to run the suite natively on FreeBSD in a
local VM, and records the runs made that way.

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
   filesystem; `tests/limits.rs` detects UFS from it:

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

## Recorded runs

| Commit | OS | Arch | Filesystems | Primaries | Profiles | Result |
| --- | --- | --- | --- | --- | --- | --- |
| `4da9dea` plus the `RawFcntl` test fix | FreeBSD 15.1-RELEASE-p7, ZFS 2.4.2 | amd64 (KVM) | UFS, ZFS | kqueue + pool, pool-only | debug, release | In each of the four runs, 341 library, 12 integration and 77 doc tests pass, and so do the `limits`, `sigterm` and `sigpipe` binaries; hazmat raw-control tests pass in both profiles. Before the fix, `supported_kinds_follow_the_kqueue_configuration` failed: its expected list lacked `RawFcntl`. |
| `6d0855a` plus the FreeBSD `CopyFileRange` route | FreeBSD 15.1-RELEASE-p7, ZFS 2.4.2 | amd64 (KVM) | UFS, ZFS | kqueue + pool, pool-only | debug, release | In each of the four runs, 346 library, 12 integration and 77 doc tests pass, and so do the `limits`, `sigterm` and `sigpipe` binaries; hazmat raw-control tests pass. The limit test found that ZFS refuses a copy crossing `RLIMIT_FSIZE` whole, where UFS completes it short. |
| `9ebdfc3` plus the FreeBSD signal tests | FreeBSD 15.1-RELEASE-p7, ZFS 2.4.2 | amd64 (KVM) | UFS, ZFS | kqueue + pool, pool-only | debug, release | In each of the four runs, 350 library, 12 integration and 77 doc tests pass, and so do the `limits`, `sigterm` and `sigpipe` binaries. The four signal tests also passed 20 repeated runs; a wait canceled with its signal pending ended as canceled every time. |
| `bd6f589` plus the FreeBSD `WatchVnode` route | FreeBSD 15.1-RELEASE-p7, ZFS 2.4.2 | amd64 (KVM) | UFS, ZFS | kqueue + pool, pool-only | debug, release | In each of the four runs, 358 library, 12 integration and 77 doc tests pass. The eight vnode tests also passed 20 repeated runs on UFS. Revocation by forced unmount was probed by hand on md-backed UFS and a ZFS dataset. |
