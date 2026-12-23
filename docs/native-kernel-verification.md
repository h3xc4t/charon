# Native kernel verification

This checklist coordinates native runs, fixtures and fixes across machines.
Use [coverage](coverage.md) for shipped routes and the linked draft PRs for
work in progress. Run the current code on each kernel first. Run branch tests
once their implementation is available, then rerun affected checks on the
integration commit.

## Where to run

| Kernel | Local access | Standard GitHub-hosted CI |
|---|---|---|
| Linux | Linux workstation. The MacBook also has an arm64 Linux VM for a second architecture. | Ubuntu x64 and arm64. Slim is used for formatting. |
| NT | Windows 11 ARM64 QEMU guest on the MacBook and Windows Server VM. | Windows Server x64 and Windows 11 ARM64. |
| XNU | Apple Silicon MacBook. Intel requires a compatible Mac or hosted image. | macOS arm64 and Intel. |
| FreeBSD | FreeBSD 15.2 arm64 QEMU guest. Use UFS and ZFS fixtures. | None. |
| NetBSD | NetBSD 11.1 amd64 QEMU guest ([native runs](native-runs.md#netbsd-vm)). | None. |
| OpenBSD | OpenBSD 8.0 arm64 QEMU guest. The packaged Rust is below the MSRV. | None. |
| DragonFly BSD | DragonFly BSD 6.4.2 amd64 QEMU guest. The packaged Rust is below the MSRV. | None. |
| illumos | OmniOS r151060 amd64 QEMU guest ([native runs](native-runs.md#illumos-vm)). | None. |
| Redox | Redox server x86-64 QEMU guest. Cross-link against a matching relibc SDK. | None. |
| Oracle Solaris | Deferred. The installer requires an Oracle account. | None. |

On the MacBook, QEMU accelerates ARM64 guests with HVF and emulates amd64
guests with TCG. Hosted lanes cover additional architectures and images,
subject to Actions quota. Ubuntu 24.04 x64 and macOS 15 arm64 run the
full CI gates. Other full VM images run Clippy and both test profiles.
Ubuntu Slim runs formatting. [GitHub standard runner list](https://docs.github.com/en/actions/reference/runners/github-hosted-runners#standard-github-hosted-runners-for-private-repositories)

## How to hand off a run

Claim a checklist item in the draft PR before running to avoid duplicating
work. For every result, link the tested commit, command and log, and record
the kernel release or NT build, CPU architecture, Rust toolchain, filesystem,
privileges and active backend. On Unix collect `uname -a`, and on Windows use
`Get-CimInstance Win32_OperatingSystem`. Record `rustc -vV` on both.
Run `cargo clippy --locked --all-targets -- -D warnings`,
`cargo test --locked` and `cargo test --locked --release` where the target
builds. Use the project's [verification guide](verification.md) for proof
and compile-fail checks.

Mark an item green only with evidence for its stated target and outcome.
Record a skip, failed probe, missing fixture or cross-build separately, with
the next action and responsible PR. When refusal is the expected outcome,
verify the precise error, ownership and lack of side effects. On failures,
attach the smallest reproducer, iterate in the owning branch and rerun the
reproducer plus the surrounding suite. Keep logs free of host secrets.
Keep the PR in draft until all items below have evidence, then use the
summary checklist in the PR body to record sign-off.

## Linux

- [x] [#121](https://github.com/h3xc4t/charon/pull/121): Linux 6.8 ARM64
  exposed the existing SocketCAN name failure on main. The fix branch passed
  native Clippy and 770 QUIC-feature library tests in each profile, including
  protocol-specific name length and raw/ISO-TP protocol probes.
- [x] Linux 7.3.9 x86_64 at `e440e64` passed 15 consecutive Rayon release
  runs during a combined-feature build. The earlier failure did not recur.
- [x] Two Linux 6.18.65 ARM64 peers exchanged Ethernet payloads from 46
  through 1500 bytes. A temporary AF_PACKET relay on each peer carried
  Retry, TLS and a QUIC DATAGRAM round trip at `5ddc709`. The built-in
  carrier remains in [#135](https://github.com/h3xc4t/charon/pull/135).
- [ ] Verify physical serial, SPI, I²C, CAN and radio peers under
  [#145](https://github.com/h3xc4t/charon/issues/145). Confirm the Pi 5
  SPI controller routing before any transfer.
- [x] #121 raw CAN and ISO-TP probes passed on Linux 7.3.9 x86_64 in
  debug and release. A missing protocol can produce a supported refusal.
- [x] Linux 6.8 ARM64 passed `bound_can_transport_names` on an isolated
  `test118` vcan link with can-isotp and can-j1939. Separate native sockets
  exchanged 1200-byte PDUs both ways on each protocol.
- [ ] Verify physical CAN and FD bus traffic and link loss.
- [x] #118 Linux 6.8 ARM64 passed TIPC RDM loopback and IEEE 802.15.4
  creation after loading the protocol modules. A separate native TIPC
  probe exchanged messages across two namespaces over veth.
- [x] `simulated_radio_datagram` passed both ways with two mac802154_hwsim
  nodes on channel 15, PAN 0x4321, short addresses 0x100 and 0x101.
  Run both isolated fixtures with
  `cargo test --lib -- packet_can_kernel_tests --ignored`.
- [ ] #133 / #147: IEEE 802.15.4 is verified on simulated radios only
  ([native runs](native-runs.md), row #133). Run the ignored
  `engine::shared_tests::quic::radio` tests as root over two physical radios,
  with `CHARON_RADIO` naming both interfaces on PAN 0x4321 with short addresses
  0x100 and 0x101. Add acknowledgement loss at the edge of range, link-layer
  security and an unplugged adapter, which simulated radios cannot produce.
- [ ] #134 / #42: TIPC is verified on Linux 6.8 ARM64 and 7.3 x86_64, on one
  machine between two namespaces over a veth pair ([native runs](native-runs.md),
  row #134). Load `tipc`, give two linked network namespaces an identity and an
  Ethernet bearer, name them and the second one's device in `CHARON_TIPC`, and
  run the ignored `engine::shared_tests::quic::tipc` tests with
  `--test-threads=1`, as root or inside `unshare -Urnm` with a private `/run`.
  Add two machines on a wired link.
- [x] Linux 6.8 ARM64 at `83f77d3` passed the six packet/CAN tests with
  and without `CAP_NET_RAW` in debug and release. Raw and cooked names
  on all interfaces contain just the 12-byte prefix.
- [x] Linux 7.3.9 x86_64 passed pinned vectored transfers with both
  fixed opcodes enabled, ring clamping and copying-send tests. See
  [#42](https://github.com/h3xc4t/charon/pull/42) for setup flag measurements.
- [ ] Buffer backings: verify positive 2 MiB and 1 GiB hugetlb allocations,
  multi-node NUMA placement (including
  `numa_huge_pages_are_exact_or_out_of_memory` with huge pages free on
  another node only, which must fail with `OutOfMemory`), and `dax_reservation_maps_and_unmaps_persistent_memory`
  on a `MAP_SYNC` filesystem (`CHARON_DAX_DIR`). Verify
  `iova_file_mapping_or_precise_unsupported` with `CHARON_IOMMU_MAP_FILE=1`
  on a supporting kernel, device DMA and quiescent release, and actual
  DRM PRIME/V4L2/Vulkan exported objects. Run backing tests on x86_64 and
  arm64, including permission, exhaustion, descriptor cleanup and no-pin
  refusal. [#111](https://github.com/h3xc4t/charon/pull/111)
- [x] Verify `vm::sparse::CpuMemory` on Linux ARM64 in debug and release:
  sparse file blocks, overlap, visibility, partial reads, failed flush or
  replacement, cancellation and retention of uncertain addresses at teardown.
- [x] Linux 7.3.9 x86_64 without `CONFIG_ANON_VMA_NAME` verified sparse
  refusal in debug and release.
- [ ] Repeat positive x86_64 sparse tests with anonymous VMA naming enabled.
- [ ] Verify hardware sparse bindings on a GPU with native bind, flush and
  invalidate operations. Verify DMA visibility and ownership, cancellation
  after submission, partial changes and quiescent teardown before exposing
  the hardware route (#42).
- [ ] Workstation and hosted x64/arm64. Run debug and release with io_uring,
  epoll and pool-only. Verify the selected backend, cancellation, teardown
  and resource limits. Run limit tests as an unprivileged user. On a
  disposable kernel, have root lower `fs.file-max` just above
  `fs.file-nr`, then run `tests/process/portable/limits.rs` unprivileged with
  `CHARON_TEST_SYSTEM_FILE_LIMIT=1` and a raised `ulimit -n`.
  Linux 6.8 ARM64 passed the three-primary default suites in both profiles.
  The system file-table test passed on io_uring and epoll in both profiles,
  with and without `SO_PASSPIDFD`. The guest file-table limit was restored.
  Linux 7.3.9 x86_64 passed the default library suites in both profiles.
  The system-wide descriptor-limit fixture still needs an isolated x86_64
  kernel. Hosted runs remain open.
  Give a 4 GiB Linux guest temporary swap for
  `mem_advise_rejects_more_than_u32_bytes`.
- [x] Verify TCP connect setup (`registered_connect_applies_setup_before_completion`,
  `connect_setup_refuses_unsupported_options_before_connect`,
  `connect_setup_failure_reports_the_live_connection`,
  `canceled_connect_setup_only_applies_on_success`,
  `graph_waits_for_connect_setup_before_starting_dependents`, and
  `connect_setup_refuses_raw_tcp_before_connect` with `CAP_NET_RAW`) and
  mixed-width `uring_cmd128` (`mixed_width_staging_keeps_all_bytes_and_filters_failed_padding`,
  `uring_mixed_width_commands_keep_their_own_completions` on Linux 7.3+ and
  intact refusal on Linux 6.1). Done on Linux 7.3 / 6.1 x86_64 and Linux 6.8
  arm64 in debug and release.
- [x] Verify ordinary IPv4 and IPv6 ancillary receipt, intact refusal for
  Unix datagrams carrying rights, and dedicated `SCM_RIGHTS` receipt with
  atomic close-on-exec and descriptor-count checks across hosted Linux images.
  Done: every hosted Ubuntu x64 and arm64 image passed both profiles in
  [run 49678599890](https://github.com/h3xc4t/charon/actions/runs/49678599890) at `cf8bd05`.
- [ ] On native fixtures, verify direct-file AIO (`LinuxLibaio`) across
  hosted images. All five libaio fixtures passed on Linux 6.8 ARM64 in
  both profiles. Then verify `XdpSocket` in zero-copy mode on a spare interface whose
  driver supports it, and `RdmaConnection` between two adapters or against another
  host. Record each probe and run independently.
  [AF_XDP](https://github.com/h3xc4t/charon/pull/36) · [RDMA](https://github.com/h3xc4t/charon/pull/124)
- [x] Verify typed file locks (`locks::*`: whole-file and byte-range
  conflicts, shared holders, refused waits and ranges past `off_t`,
  registered and stale ids) and the process, pipe and futex operations
  (`wait_child`, `pipe`, `futex` filters) on io_uring, epoll and pool-only.
  Done on Linux 6.8.0-151 arm64 (ext4) at `0bf7fb4` in debug and release:
  634 library, 12 integration and 81 doc tests, and with the `quic`
  feature native Clippy, rustdoc and 647 library tests. `mem_advise_rejects_more_than_u32_bytes`
  needs `vm.overcommit_memory=1` in the 4 GiB guest: with the heuristic
  default its mapping of more than 4 GiB fails with `ENOMEM`, at `015717f`
  (main) too. Hosted x64 remains open with the workstation item above.
- [x] Verify `SerialControl` on pseudoterminals (`serial::*`): configuration
  and read-back, rollback of ignored size and parity, discarding, exclusive
  access, transfers, short writes, hangup, stale ids and refusals. Done on
  Linux 6.8.0-151 arm64 at `72254dd` with io_uring, epoll and pool-only in
  debug and release (641 library tests; 654 with `quic`).
- [x] Verify `I2cControl` on the `i2c-stub` adapter (`i2c::*`, with
  `CHARON_I2C_STUB=1`): functions, selection, SMBus quick, byte, byte-data
  and word-data round trips, an absent device (uncertain failure), a
  claimed address (`EBUSY`), stale ids and non-adapter descriptors. Done
  on Linux 6.8.0-151 arm64 at `65a9b90` with io_uring, epoll and
  pool-only, with and without `Inline`, in debug and release (648 library
  tests; 661 with `quic` in release, where the debug run hit the
  reservation-naming race #96 fixes).
- [ ] Verify `I2C_RDWR` combined transfers, NACK, arbitration loss,
  timeouts, SMBus block transfers, packet error checking and adapter
  removal on an adapter with `I2C_FUNC_I2C` and a controlled device. The
  local `i2c-stub` adapter reports SMBus functions only.

- [x] #68: verify software ETF transmit-time pacing on Linux 6.8 ARM64
  through io_uring and epoll in both profiles. Hardware offload remains
  a separate fixture.
- [ ] #42: script the guest reset under a connected Linux vhost socket and
  record how long the host's connection stays established, for stream and
  sequenced packet. One manual run each exists ([quirks](quirks.md)).
- [x] #76: verify VM sockets (`AF_VSOCK`, `SocketDomain::Vsock`,
  `VsockAddress`) on Linux 6.8 ARM64 with `vsock_loopback` across io_uring,
  epoll, pool-only and `Inline` in debug and release: stream creation,
  `Inline` bind/listen on `(CID_LOCAL, PORT_ANY)`, connect/accept round
  trips, local/peer CID and port reporting (noting connected Linux clients
  report `CID_ANY` locally), datagram `ENODEV` refusal, unbound-port and
  mismatched-family refusals, and duplicate blocking-mode restoration.
- [x] #77: verify Linux `AF_NETLINK` (`SocketDomain::Netlink`,
  `NetlinkProtocol`, `NetlinkAddress`, `NetlinkRecords`,
  `NetlinkReplyTracker`) on Linux 6.8 ARM64 across io_uring, epoll,
  pool-only and `Inline` in debug and release: `Datagram`/`Raw` socket
  creation, `BlockingPool` bind (`NetlinkAddress::kernel()`), `local_address`
  decoding, `Connect`/`Send`/`Recv` `RTM_GETLINK` multipart dumps, `Stream`
  and `SendZeroCopy` refusals, unprivileged `RTM_NEWLINK` `PermissionDenied`,
  cancellation, teardown and duplicate blocking-mode restoration (plus
  x86_64 hosted re-check below with hosted images).
- [ ] #79: Linux is verified over a real link, with and without pairing
  ([native runs](native-runs.md), row #131). Verify Bluetooth RFCOMM and
  L2CAP independently on each available BSD adapter, including socket creation, address/name
  conversion, missing-adapter and permission refusal, peer loss,
  cancellation and teardown. On Windows, verify RFCOMM creation and
  `ConnectEx`/`AcceptEx` capability refusal with a radio; Windows L2CAP and
  Bluetooth datagram sockets are intentionally unsupported. Record
  cross-target checks separately from native adapter evidence.
- [ ] #132 / #42: Linux is verified on virtual buses only
  ([native runs](native-runs.md), row #132). Run the ignored
  `engine::shared_tests::quic::can` tests as root over two CAN controllers,
  with `CHARON_CAN` naming both interfaces: at least one classical and FD
  pair, and an XL pair when available. Add bus-off with automatic restart
  and an unplugged bus, which a virtual bus cannot produce.

### Software ETF fixture

On a disposable Linux guest, use a veth pair across namespaces to exercise
`SCM_TXTIME` scheduling through software ETF. The native test needs the
peer namespace path and privileges to enter it. Install a static neighbor
entry so ARP traffic does not pass through the ETF qdisc.

```sh
set -eu
ns=charon-etf
sudo ip netns add "$ns"
trap 'sudo ip netns delete "$ns"; sudo ip link delete ch-etf-tx 2>/dev/null || true' EXIT
sudo ip link add ch-etf-tx type veth peer name ch-etf-rx
sudo ip link set ch-etf-rx netns "$ns"
sudo ip link set ch-etf-tx address 02:00:00:00:68:01
sudo ip netns exec "$ns" ip link set ch-etf-rx address 02:00:00:00:68:02
sudo ip addr add 192.0.2.1/30 dev ch-etf-tx
sudo ip link set ch-etf-tx txqueuelen 1000 up
sudo ip netns exec "$ns" ip addr add 192.0.2.2/30 dev ch-etf-rx
sudo ip netns exec "$ns" ip link set ch-etf-rx up
sudo ip neigh replace 192.0.2.2 lladdr 02:00:00:00:68:02 nud permanent dev ch-etf-tx
sudo tc qdisc replace dev ch-etf-tx root etf clockid CLOCK_TAI delta 100000000
test_bin=$(cargo test --locked --lib --no-run --message-format=json |
  jq -r 'select(.reason == "compiler-artifact" and .profile.test and .target.kind == ["lib"]) | .executable')
test -x "$test_bin"
sudo env CHARON_TEST_ETF_NETNS="/var/run/netns/$ns" "$test_bin" --ignored transmit_time_is_paced_by_etf
tc -s qdisc show dev ch-etf-tx
```

Repeat with `--release` in the build command. Verify hardware offload
separately on a NIC that supports launch time.

## NT

- [ ] Buffer backings: verify section handle transfer, AWE remapping,
  nonpaged/large/giant page allocation, and multi-node NUMA preference on
  native x64 and arm64. Run ignored `buf::windows::tests` with the
  lock-pages privilege enabled. Set `CHARON_WINDOWS_GIANT=1` on a positive
  giant-page fixture. Verify actual D3D12 and Vulkan imported device objects
  on graphics hardware. [#111](https://github.com/h3xc4t/charon/pull/111)
- [ ] On the Server VM and hosted x64/ARM64, run the IOCP baseline.
  Exercise registered overlapped pipes or files, socket lifetime, console
  signal delivery, cancellation and teardown. Windows 11 Pro build 26200,
  NTFS and native Rust 1.100.0 ARM64 passed the full suites in both profiles
  and Clippy. Server and hosted reruns remain open.
- [ ] On Windows, run IOCP DNS cancellation tests:
  `pending_lookup_cancellation_discards_only_its_own_result`,
  `canceled_lookup_cannot_discard_another_slots_result`,
  `queued_callback_is_discarded_and_its_slot_reused`,
  `provider_abort_fails_as_a_timeout` (confirm the exact Winsock error code
  returned on an expired provider wait; test assumes `WSA_E_CANCELLED`), and
  `teardown_leaves_a_pending_lookup_its_record_and_port`. Also observe a
  synchronous `GetAddrInfoExW` return natively. Windows 11 ARM64 passed
  all five callback fixtures. An instrumented run observed synchronous
  success for `127.0.0.1` and `::1`, and `WSA_IO_PENDING` for `localhost`.
  With an unresponsive guest resolver, Winsock returned
  `WSAHOST_NOT_FOUND` after about 12 seconds in both profiles. The expired
  provider-wait callback code still needs a native fixture.
- [ ] Verify read-only `FSCTL_GET_COMPRESSION` on NTFS and intact refusal
  on unsupported handles, native socket setup and both Windows handle-transfer
  routes across hosted Windows images (x64 and ARM64). The Windows 11 ARM64
  guest passed its device-control and both handle-transfer fixtures.
- [ ] Probe IoRing and registered socket I/O on capable builds. Exercise
  completion coexistence, registration lifetime and refusal when absent.
  Windows 11 Pro 25H2 arm64 (10.0.26200, NTFS, IoRing v4, virtualised QEMU
  NVMe) verified 24/24 `ioring` + `coexistence` tests in debug and release
  plus 44/44 `ioring`/`rio`/`coexistence`/`slab` tests for IoRing registered
  buffers (`BuildIoRingRegisterBuffers` / `IORING_REF_REGISTERED`), and
  34/34 `rio` + `coexistence` + `coverage` tests in debug and release for
  RIO flagged `AcceptEx` handoff, `Config::rio_queue_depth`, registration-wide
  send exclusion vs separate slab registrations, `RIOSendEx`/`RIOReceiveEx`
  UDP messages (`IP_PKTINFO`, empty/truncated datagrams, refusals, queue
  saturation, socket-close cancel and pending teardown), and 75/75
  `coexistence` + `iocp` + `ioring` + `rio` + `task_readiness` tests in debug
  and release for dedicated `IORING_KEY` / `RIO_KEY` secondary wakeup
  isolation (including parked `Readiness` waiter, coalescing, late control
  packets, cancellation and shutdown stress); Windows Server x64,
  bare-metal NVMe latency/throughput re-check, and absence-probe builds
  remain open, as do hosted reruns.
  Verify that an in-flight RIO send excludes disjoint slices of its own
  registration until terminal completion. Staged-packet readiness also
  passed on Windows 11 ARM64 in both profiles.
  [IoRing](https://github.com/h3xc4t/charon/pull/33) · [RIO](https://github.com/h3xc4t/charon/pull/35)
- [x] Verify `LockFileEx` waits, cancellation, fail-immediately conflicts
  without a stray packet and whole-file locks; `ConnectNamedPipe` before and
  after a client, cancel and reuse; `DisconnectNamedPipe` and `UnlockFileEx`
  with and without `Inline`; exhaustion, stale ids and teardown with eight
  waits pending; and message-mode `Write`/`Read` round trips
  (`device_controls::*`). Done on Windows 11 Pro 25H2 arm64 (10.0.26200,
  NTFS) at `0bf7fb4` in debug and release: 338 library, 11 integration and
  81 doc tests. Windows Server and x64 remain open.
- [ ] Route and verify Windows communication ports (`SetCommState`,
  `WaitCommEvent`). The Windows 11 arm64 guest binds its PL011 UART as a
  SerCx2 controller with no communication port, so it cannot run them. At
  `72254dd` the suite passes in debug and release (338 library tests), with
  `SerialControl` declined.
- [x] #130: verify Windows `AF_HYPERV` on a Hyper-V host: loopback connect,
  accept, names, refusals and two-way QUIC, and connections in both
  directions with a FreeBSD guest. Windows 11 ARM64 without Hyper-V refuses
  creation with `WSAENETDOWN`. See the [fixture](#hyper-v-socket-fixture).
- [ ] #130 / #42: run the same tests on bare-metal Hyper-V, on ARM64 and
  from inside a Windows guest (`HyperVId::PARENT`).

### Hyper-V socket fixture

Use a disposable Windows image with the Hyper-V role. Nested
virtualization is enough. Run the loopback tests there:

```sh
cargo test --lib --features quic -- --include-ignored a_hyperv quic_crosses_hyperv
```

For the guest pair, register both services on the host, start a FreeBSD
guest with `kldload hv_sock`, start the host's test, then the guest's within
its wait:

```powershell
$base = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization\GuestCommunicationServices'
foreach ($port in '0c4a0003', '0c4a0004') { New-Item "$base\$port-facb-11e6-bd58-64006a7986d3" }
cargo test --lib -- --include-ignored a_host_and_its_guest_connect_both_ways
```

```sh
cargo test --lib --features quic -- --include-ignored a_guest_and_its_host_connect_both_ways
```

## QUIC provider

- [x] #119 ARM64 macOS, Linux, FreeBSD and Windows passed the QUIC feature
  gates with AWS-LC, including 1-RTT rollover, delayed packets and retirement
  of old keys. Linux and FreeBSD exercised independent kTLS directions.
  Linux x86-64 also exchanged QUIC DATAGRAM payloads with aioquic 1.10.0
  over UDP after Retry and fixture certificate validation.
- [ ] #148 covers remaining hosted profiles and hardware TX/RX evidence.
  All ten Linux worker machines reported fixed-off TLS hardware offload.
  Separate NIC counters from kernel software TLS results.

## XNU

- [ ] [#120](https://github.com/h3xc4t/charon/pull/120): verify QUIC over
  connected and addressed Unix datagrams on applicable primaries, including
  native source identity, Retry/NEW_TOKEN policy, truncation, rights cleanup,
  cancellation and teardown. Preserve UDP interoperability.

- [x] #118 Darwin arm64 passed event filtering, header validation,
  cancellation, pending teardown, controller lookup and the attach or
  permission-refusal fixture. Raw NDRV creation returned `EPERM`.
- [ ] #147 requires controlled event delivery, positive control attachment
  and release, and privileged NDRV traffic and teardown on a spare interface.

- [x] On Apple silicon, `cargo test --lib -- metal --ignored` passed all
  three shared, no-copy and GPU-write fixtures in debug and release.
- [ ] Buffer backings: run `intel_superpage_slab_is_writable` on native
  Intel macOS with available 2 MiB pages. Verify IOSurface/Mach memory and
  repeat the Metal fixtures on Intel, including GPU access and teardown.
  [#111](https://github.com/h3xc4t/charon/pull/111)
- [ ] Run kqueue and pool-only on the MacBook and a hosted Intel image.
  Close the existing `RawFcntl` support assertion, run the raw-control,
  signal and limit tests and verify fallback, wakeup and teardown.
  macOS 27.3 ARM64 passed the kqueue and pool-only suites and all six
  `raw_fcntl hazmat` cases in both profiles. The hosted Intel rerun remains open.
- [x] macOS 27.3 ARM64 passed all eight vnode fixtures in both profiles.
  The tests cover rename, delete and content changes, independent watches
  on one descriptor, cancellation isolation and slot reuse.
  [BSD follow-up](https://github.com/h3xc4t/charon/pull/18)
- [x] Verify typed datagram ancillary data, default refusal of non-atomic
  handle receipt, T1 opt-in delivery and descriptor cleanup on truncation.
  Done on macOS 27.2.1 arm64 at `53ca91c` in both profiles.
  [Ancillary messages](https://github.com/h3xc4t/charon/pull/23) · [Handle transfer](https://github.com/h3xc4t/charon/pull/24)
- [x] On macOS 27.3 arm64, `test --lib -- kernel_aio` passes in both
  profiles with `DarwinPosixAio` active. Covered scalar and vectored
  (`ReadvDirect`/`WritevDirect`, `MAX_IOV`) transfers, short counts, EOF,
  declines, cancellation, capacity (`Busy` at the per-process limit),
  simultaneous engines, teardown, and the forced `SIGEV_SIGNAL` fallback
  (unclaimed/claimed states, `aio_cancel` + `EVFILT_USER`, `SignalWait`
  collision refusal, and stray signal delivery). See
  [recorded runs](native-runs.md#recorded-runs).
- [ ] On macOS 15, run the same filter in both profiles with `SIGEV_KEVENT`
  inactive (both unclaimed pool fallback and claimed `SIGEV_SIGNAL`
  fallback).
- [x] Verify `flock` locks and refusals (`locks::*`) with kqueue and
  pool-only. Done on macOS 27.3 arm64 (APFS) at `0bf7fb4` with every local
  gate in AGENTS.md except Kani, which passed all 90 harnesses at
  `d8643c1`.
- [x] Verify `SerialControl` on pseudoterminals, including the unenforced
  `TIOCEXCL` and one-byte kqueue writes to a blocking controller. Done on
  macOS 27.3 arm64 at `72254dd` with every local gate in AGENTS.md (Kani:
  90 harnesses).
- [ ] #76 / #42: run `AF_VSOCK` stream round trips
  (`a_vsock_stream_binds_connects_and_names_each_end`) inside a macOS
  Virtualization.framework guest (bare macOS hosts lack a virtio-vsock
  transport and refuse socket creation with `ENODEV`).
- [x] #77: verify macOS `AF_ROUTE` (`SocketDomain::Route`, `RouteProtocol`,
  `SocketType::Raw`, `RouteRecords`, `RouteReplyTracker`) on macOS 27.3
  arm64 across kqueue and pool-only in both profiles: loopback `RTM_GET`
  queries filtering concurrent notifications, `Stream`/`Datagram` and
  unprivileged `RTM_DELETE` refusals, cancellation, teardown and duplicate
  blocking-mode restoration.

## FreeBSD

- [ ] Buffer backings: verify shrink-sealed memfd ranges, large-page slabs
  and netmap VALE extra-buffer exhaustion and recovery on native arm64 and
  amd64. Run `buf::netmap::tests -- --ignored` with `/dev/netmap` access.
  Set `CHARON_FREEBSD_GIANT=1` on an available 1 GiB page fixture.
  [#111](https://github.com/h3xc4t/charon/pull/111)
- [x] Boot the native guest, record the setup and recreate UFS and ZFS
  fixtures. Run kqueue and pool-only, including raw-control, signal and
  limit tests. Verify the file reservation behavior on both filesystems.
  Done on FreeBSD 15.1 arm64 and amd64, both filesystems and both profiles
  ([native runs](native-runs.md#recorded-runs)).
  [Fallocate](https://github.com/h3xc4t/charon/pull/13)
- [ ] Verify file-range copy short counts and failure effects, vnode
  duplicate and cancellation behavior, and thread-directed and queued
  real-time signal delivery.
  [BSD follow-up](https://github.com/h3xc4t/charon/pull/18)
- [x] Verify kernel AIO capacity, cancel, notification and teardown on
  amd64, ZFS and UFS. [AIO](https://github.com/h3xc4t/charon/pull/34)
- [x] Repeat kernel AIO on arm64 (including #57 vectored `aio_readv`/
  `aio_writev`, `MAX_IOV`, declines, cancellation, capacity and simultaneous
  engines). Done on FreeBSD 15.2-RELEASE arm64 (UFS, Rust 1.100.1) in debug
  and release (11/11 `kernel_aio` tests; native Clippy clean). FreeBSD amd64
  and ZFS re-checks for vectored AIO remain open. [Kernel AIO follow-ups](https://github.com/h3xc4t/charon/pull/57)
- [x] #69: verify `SCM_RIGHTS` send/receive with atomic `MSG_CMSG_CLOEXEC` and
  truncation/surplus/rejection cleanup, kqueue notifier saturation and wakeup
  delivery, shared worker traffic, non-IP descriptor identity, restored modes
  across duplicates, descriptor counts across cancellation and teardown, and
  simultaneous engines. Done on FreeBSD 15.2-RELEASE arm64 (UFS, Rust 1.100.1)
  in debug and release (513 library, 12 integration and 81 doc tests; native
  Clippy clean). [Handles](https://github.com/h3xc4t/charon/pull/24) · [BSD readiness](https://github.com/h3xc4t/charon/pull/69)
- [x] Run `locks`, `wait_child`, `pipe` and `futex`, then the full suite,
  on kqueue, kqueue with kernel AIO and pool-only. Done on FreeBSD
  15.2-RELEASE arm64 (UFS) at `0bf7fb4` in debug and release (482 library,
  12 integration and 81 doc tests), plus `quic` Clippy, rustdoc and both test profiles (495 library
  tests).
- [x] Verify `SerialControl` on pseudoterminals, including the 115200
  clamp rollback and the refused hangup read (`ENXIO`). Done on FreeBSD
  15.2 arm64 at `72254dd` in debug and release (489 library tests; 502
  with `quic`).
- [x] #130: verify FreeBSD `AF_HYPERV` on an amd64 Hyper-V guest: single
  bind, names, refusals and connections in both directions with the
  [Hyper-V host](#hyper-v-socket-fixture).
- [ ] #130 / #42: repeat on an ARM64 Hyper-V guest.
- [x] #77: verify FreeBSD `AF_ROUTE` (`SocketDomain::Route`, `RouteProtocol`,
  `SocketType::Raw`, `RouteRecords`, `RouteReplyTracker`) on FreeBSD 15.2
  ARM64 (UFS) across kqueue and pool-only in debug and release: loopback
  `RTM_GET` queries filtering notifications, non-raw and unprivileged
  `RTM_DELETE` refusals, cancellation, teardown and duplicate blocking-mode
  restoration.

## NetBSD

- [ ] Run `cargo test --lib -- packet_can_kernel_tests` on NetBSD 11.1:
  record whether raw `AF_CAN` creation is supported and verify the address
  name when it is. The family exposes only classic raw CAN; FD, ISO-TP and
  J1939 are Linux-only.
- [x] Provision native access and establish the toolchain, kqueue build
  and runtime probe. Pin notifier behavior, fd identity, signals and
  supported filters. [Additional kqueue targets](https://github.com/h3xc4t/charon/pull/39)
- [x] Run kqueue and pool-only tests for pipes and sockets, timer and
  signal wakeups, cancellation, stale events and teardown, in both
  profiles.
- [x] Pin UDP packet information, source selection and truncation, then
  route `SendMsg` and `RecvMsg` (also on OpenBSD).
- [x] Run the `fcntl` command table (`raw_fcntl`) natively.
- [x] Run `test --lib -- kernel_aio` with a claimed signal in both
  profiles: `BsdKernelAio` activates and passes transfers, EOF, declines
  (including `ReadvDirect`/`WritevDirect` decline to the pool), cancellation,
  capacity, simultaneous engines and teardown. Re-verified for #57 on NetBSD
  11.1 amd64 (TCG, FFS, Rust 1.100.1) in debug and release (12/12 tests;
  native Clippy clean).
- [x] Run `locks`, `wait_child`, `pipe` and `futex`, then the full suite.
  Done on NetBSD 11.1 amd64 (TCG) at `0bf7fb4` with Rust 1.100.1 in debug
  and release: 443 library (10 ignored), 12 integration and 81 doc tests.
- [x] Verify `SerialControl` on pseudoterminals and the hangup read, which
  kqueue refuses (`ENOENT`) or leaves waiting. Done on NetBSD 11.1 amd64
  at `2b0cc49` (`serial` filter, debug and release; native Clippy).
- [x] #69: verify `SCM_RIGHTS` send/receive with atomic `MSG_CMSG_CLOEXEC` and
  truncation/surplus/rejection cleanup, kqueue notifier saturation and wakeup
  delivery, shared worker traffic, non-IP (`AF_UNIX`) descriptor identity and
  IPv4 refusal, restored modes across duplicates, descriptor counts across
  cancellation and teardown, and simultaneous engines. Done on NetBSD 11.1
  amd64 (TCG, FFS, Rust 1.100.1) in debug and release (22 focused library
  tests; native Clippy clean). [BSD readiness](https://github.com/h3xc4t/charon/pull/69)
- [ ] #77 / #42: run `route` kernel and unit tests natively on NetBSD 11.1.

## OpenBSD

- [x] Run the NetBSD checks on a guest, in both profiles, with packaged
  Rust below the MSRV. `EVFILT_USER`, `sigwait`-based signal waits (Q2),
  `raw_fcntl` and the resolver codes pass. The OpenBSD 8.0 ARM64 guest
  also passed both profiles at `5eef543` with Rust 1.98.1 using the
  compatibility settings in [native runs](native-runs.md#dragonfly-bsd-vm).
- [ ] Repeat at the MSRV once OpenBSD packages it.
- [x] Run `locks`, `wait_child`, `pipe` and `futex`, then the full suite.
  Done on OpenBSD 8.0 arm64 at `0bf7fb4` with Rust 1.98.1
  (`--ignore-rust-version`, `box_vec_non_null` enabled) in debug and
  release: 429 library (10 ignored), 12 integration and 81 doc tests.
- [x] Verify `SerialControl` on pseudoterminals and the hangup read, which
  can wait while device output is unsent. Done on OpenBSD 8.0 arm64 at
  `2b0cc49` with Rust 1.98.1 (`serial` filter, debug and release).
  Clippy 1.98 flags `expect` in `tests/process/unix/limits.rs`, which
  Clippy 1.100 allows; native Clippy at the MSRV waits for the package.
- [x] #69: verify `SCM_RIGHTS` send/receive with atomic `MSG_CMSG_CLOEXEC` and
  truncation/surplus/rejection cleanup, kqueue notifier saturation and wakeup
  delivery, shared worker traffic, non-IP (`AF_UNIX`) descriptor identity and
  IPv4 refusal, restored modes across duplicates, descriptor counts across
  cancellation and teardown, and simultaneous engines. Done on OpenBSD 8.0
  arm64 (HVF, FFS) with Rust 1.98.1 compatibility mode (`--ignore-rust-version`,
  `box_vec_non_null` enabled; `ulimit -d` raised for release LTO) in debug and
  release: 472 library (10 ignored), 12 integration and 81 doc tests. MSRV
  re-check remains open above. [BSD readiness](https://github.com/h3xc4t/charon/pull/69)
- [ ] #77 / #42: run `route` kernel and unit tests natively on OpenBSD 8.0.

## DragonFly BSD

- [x] Provision native access and run kqueue and pool-only, in both
  profiles, with packaged Rust below the MSRV.
- [x] Find the cause of the intermittent single-test failures.
  `a_refused_connect_fails` connected to a freed ephemeral port that a
  parallel test could take; it now holds the port with a bound socket that
  never listens (15 of 15 debug runs clean, against 2 failures in 10).
  `kqueue_file_mapping_round_trip` sees `MemUnmap` fail with `ENOMEM`
  (`OutOfMemory`, effect `Uncertain`) in about one release run in five
  under the parallel suite: the fixed-replacement `mmap` is refused by the
  kernel, and the engine reports it as [Q7](quirks.md) requires.
- [ ] Find why fixed replacement fails with `ENOMEM` on DragonFly under
  load, and decide whether the unmap should retry. It needs the kqueue
  tests running in parallel: alone the test passed 40 of 40, the module
  serially 15 of 15, and the module in parallel failed about one run in
  ten. A C reproducer of `MAP_FIXED` replacement over a shared file
  mapping, with mapped I/O and concurrent mappings or fixed replacements
  on other threads, did not fail in 50,000 rounds, and no failure
  occurred in 30 runs under `ktrace`.
  Repeat at the MSRV once DragonFly packages it.
- [x] Find why `a_cancelled_close_hands_the_descriptor_back` fails under the
  parallel suite. The single pool worker took every close before its
  cancel in all ten rounds, which is timing, not a lost cancel: it passed
  20 of 20 isolated runs. The test now continues rounds until one close
  is withdrawn.
- [x] Pin kqueue vnode behaviour on DragonFly 6.4.2 (HAMMER2) and record it in
  [vnode watches](quirks.md#vnode-watches): truncation reports `WRITE`,
  unlinking a name that is not the last reports nothing, and a pipe is
  refused with `EOPNOTSUPP`. A C probe confirmed each against FreeBSD 15.2
  UFS, and the vnode tests pass on both.
- [x] Verify `SerialControl` on pseudoterminals. Done on DragonFly 6.4.2
  amd64 at `2b0cc49` with Rust 1.98.1 (`serial` filter, debug and
  release).
- [x] #69: verify `SCM_RIGHTS` send/receive with atomic `MSG_CMSG_CLOEXEC` and
  truncation/surplus/rejection cleanup, kqueue notifier saturation and wakeup
  delivery, shared worker traffic, non-IP descriptor identity, restored modes
  across duplicates, descriptor counts across cancellation and teardown, and
  simultaneous engines. Done on DragonFly 6.4.2 amd64 (TCG, HAMMER2) with
  Rust 1.98.1 compatibility mode (`--ignore-rust-version`, `box_vec_non_null`
  enabled) in debug and release (22 focused library tests). MSRV re-check
  remains open above. [BSD readiness](https://github.com/h3xc4t/charon/pull/69)
- [ ] #77 / #42: run `route` kernel and unit tests natively on DragonFly BSD.

## illumos

- [x] Verify `SystemVMemory` normal, ISM and DISM modes in both profiles
  (`buf::sysv::tests`, including ignored fixtures), with lock-memory
  allowance where required ([native runs](native-runs.md#recorded-runs)).
  [#111](https://github.com/h3xc4t/charon/pull/111)
- [x] Provision native access and establish a build: the pool-only engine
  builds and is Clippy-clean on OmniOS r151060 at the MSRV, and the
  library tests pass ([native runs](native-runs.md#recorded-runs)).
- [x] Probe event ports and `/dev/poll`: notification, rearm, hangup,
  `SHUT_WR` and removal behave as [coverage](coverage.md#event-ports)
  records. [#38](https://github.com/h3xc4t/charon/pull/38)
- [x] Verify the event-port pipe and socket routes for capacity, stale
  events after cancellation, re-association, EOF, wakeup, teardown, send,
  accept/connect with blocking-mode restore, connected-socket transfer,
  refused connect and vectored write in both profiles
  (`engine::illumos_tests`). The `/dev/poll` TCG measurement is recorded
  separately ([coverage](coverage.md#event-ports)); a hardware or KVM
  measurement stays open.
- [ ] Measure one-shot `/dev/poll` against event ports on hardware or KVM
  (QEMU TCG distorts syscall cost, leaving the 0.76x/0.96x result
  inconclusive; see [coverage](coverage.md#event-ports)).
  [#38](https://github.com/h3xc4t/charon/pull/38)
- [ ] Run the Unix engine suite (`tests/kernel/unix`), which is not built
  for illumos. In a trial run after fixing `send_nowait`, 136 passed, 44
  failed and two hung (`locks::waiting_pool_locks_a_registered_file_after_the_holder_releases_it`
  and `repeaters::a_lane_frees_only_when_its_event_is_taken`, which waits
  in `read_exact` after the refused blocking-pipe write). The failures are
  blocking pipes without `POOL_MAY_WAIT` (24), operations not wired on
  illumos (`Statx`, `MemAdvise`, `ResolveDns`, `RawFcntl`, direct I/O and
  waiting-pool socket routes; 13), and illumos test assumptions (`ioctl(FIONBIO)`
  setting `O_NDELAY` `0x04` instead of `O_NONBLOCK` `0x80` on OmniOS,
  `flock` and pty `EINVAL`, and a borrowed blocking Unix-domain connect; 7).
- [x] Build and run the pool-only engine with the lock, process, pipe and
  futex operations. Done on OmniOS r151060 amd64 at `d8643c1` in debug and
  release: 211 library, 12 integration and 81 doc tests, and native
  Clippy with `--all-targets -D warnings`.
- [x] Build `SerialControl` and probe pseudoterminal termios with
  `ptem` and `ldterm` pushed: settings apply, `TIOCEXCL` is refused with
  `EINVAL`, and the controller sees no hangup. Native Clippy is clean at
  `2b0cc49`; the Unix engine suite that holds its tests is not built for illumos.
- [ ] #77 / #42: run `AF_ROUTE` unit and kernel tests natively on OmniOS / illumos.

## Oracle Solaris

- [ ] Deferred until an Oracle account or external Solaris host is available.
  Record the release, toolchain and native build and probe event ports and `/dev/poll`.
- [ ] Verify the scoped pipe and socket routes for rearm, capacity, stale
  events, cancellation, wakeup and teardown on Solaris itself.
  [Event ports](https://github.com/h3xc4t/charon/pull/38)
- [ ] #77 / #42: run `AF_ROUTE` unit and kernel tests natively on Oracle Solaris.

## Redox

- [x] #54: Cross-link test binaries using the SDK built with the guest image.
- [x] #54: Run the library tests in debug and release on the guest. Verify
  explicit and current file offsets, descriptor-relative path operations
  and direct-I/O refusal.
- [x] #54: Expand native coverage for cancellation, exhaustion, descriptor
  errors, symlink failure effects and scoped teardown.
- [x] #54: Probe `/scheme/event` for pipe and socket readability and
  registration removal. A dedicated readiness primary is feasible.
- [x] #54: Redox 0.5.12 build 620 on x86_64 KVM with two vCPUs passed
  ten focused timer-order runs and three parallel 246/246 library runs
  per profile. Use a virtual NIC even for loopback. A guest without a NIC
  failed the TCP readiness test. The e1000 fixture used restricted networking.
- [x] Redox readiness: verify the event-scheme primary, remote/pool wakeups,
  task adapters, cancellation, stale events, exhaustion and stream EOF.
- [x] QUIC on Redox: run the `quic` tests in debug and release on the guest.
- [ ] QUIC on Redox: pass shared memory between processes.

## CI and sign-off

- [x] `actionlint` 1.7.12 passed. CI has only a manual dispatch trigger, and
  main has no required status checks. A local test of the release workflow's
  shell guard accepted a successful main run for the tagged SHA and refused
  an empty result. The hosted release check remains open below.
- [ ] After hosted quota returns, link a successful run of every configured
  image, dispatched on the PR branch.
- [ ] Verify the release guard accepts a tag whose commit has a
  successful CI run dispatched on main and refuses a commit without one.
  Link the evidence and confirm every kernel above has completed native sign-off.

## Integration sign-off

- [ ] Reconcile the recorded runs against the final integration commit.
  Repeat changed routes on each applicable primary and record any missing
  fixtures, skipped tests or compiler limitations separately.
- [ ] Verify every public operation has a tested route or an explicit
  refusal on each target. Check that internal opcodes stay inaccessible
  through public submission and binding APIs.
- [ ] Verify the hosted workflow policy and release checks on main.
  Record the supported kernel and architecture matrix for the C ABI.
