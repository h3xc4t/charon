# Checked native records · #152

Complete this audit before carrier work. Follow the [conversion rules](../rust-guidelines.md)
and [ABI contract](../architecture.md). Scope includes library code and test fixtures.
A checked item means its eligible sites have been migrated or ruled out with evidence.

- [x] Shared `src/abi.rs` helper, Unix Bluetooth RFCOMM/L2CAP, Linux Netlink message header and inotify event header.
- [x] Unix peer decoding (`AF_INET`, `AF_INET6`, `AF_VSOCK`, `AF_NETLINK`) and Windows RFCOMM `SOCKADDR_BTH`. Excluded: `sockaddr_ll`, CAN and BSD route records already decode named fields from checked byte ranges without `unsafe`, and their lengths vary by protocol or OS. `SocketAddrArg` encoders pass a stack record's address for the duration of a callback, which is FFI lifetime establishment.
- [x] Control records (`sys::control::Header` for Unix and Windows `cmsghdr`; Linux rights keep a Linux-layout mirror Kani checks on any host), packet info, `sock_extended_err`, Unix and Windows resolver addresses, `sockaddr_ll` and `sockaddr_can` prefixes, CAN frames, the `RouteHeader` prefix, the Windows rename header, Darwin kernel events, Redox events, system addresses and test fixtures. Excluded: per-OS route message headers (OpenBSD moves `rtm_flags`), own and network-order wire formats (`handle_wire`, QUIC, TLS record framing), single scalars, kernel-shared rings, typed kernel out-buffers, engine buffer views, function-pointer transmutes and FFI lifetimes (`SocketAddrArg`, sockaddr out-parameters, `sock_filter`).
- [ ] Audit `uring.rs`, `iocp.rs`, `ioring.rs`, `rio.rs`, `pbuf.rs`, `redox_event.rs`, signals, lookup, resolve and sparse VM. Check who owns each byte while a view exists.
- [ ] Audit buffers, CPU operations, options, crypto, QUIC records and remaining tests. Check new code added since the inventory. Document exclusions in the PR.
- [ ] Sweep `src` for what Clippy cannot see. Done: constant sizes and narrowings use `num::size_u32`, `size_i32`, `size_u8`, `const_u32` and `const_i32` instead of `unwrap_or(0)`; `posix_aio::submit_changes` returns an error instead of submitting nothing; RSA signs and verifies by reference instead of cloning the key per operation. Reviewed and kept: lint escapes for kernel-shared atomics, enum discriminants, `num.rs` widenings and foreign APIs without an error path (quinn, rustls); cursor ends (`get(next..).unwrap_or_default()`); saturating shifts; fallbacks on external values that are in range or deliberate. Remaining: the five `#[expect(clippy::panic)]` invariant helpers in `engine.rs`, `op.rs` and `secondary.rs` (can a type carry them?); `Vec`/`VecDeque`/`BinaryHeap` growth that relies on startup capacity without an assertion (`engine.rs` free list, `quic/endpoint.rs` connections, `timers.rs`, `ioring.rs`, `rio.rs`, backend `poll` outputs); clones in `engine.rs`, `graph.rs`, `cpu.rs` and `secondary.rs`.
- [x] Record the conversion ranking, the copy rule and the sweep classes in `AGENTS.md` and the Rust guidelines.
- [ ] Run applicable native, Miri, Kani and cross-target gates. Record evidence in #152. Remove this plan when shipped.

Search symbols and references first. For syntax coverage search `src` and `tests` for
`read_unaligned`, `write_unaligned`, `from_raw_parts`, `copy_nonoverlapping`, `transmute`,
pointer casts and multi-field byte encoders. Check both directions. Extend dependency
and module target gates together only where used.

Prefer private integer layouts with size and offset checks against OS headers.
Test aligned borrowing, odd offsets, short inputs, suffixes and invalid fields.
A fixed-size owned fallback needs no allocator. Keep scalar endian conversions,
function pointers, volatile or concurrently mutated ring slots, uninitialized
storage and raw FFI lifetime establishment outside the helper. Never copy a
foreign struct into a byte slice merely to route it through a cast.
