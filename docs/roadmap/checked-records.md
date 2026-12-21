# Checked native records · #152

Complete this audit before carrier work. Follow the [conversion rules](../rust-guidelines.md)
and [ABI contract](../architecture.md). Scope includes library code and test fixtures.
A checked item means its eligible sites have been migrated or ruled out with evidence.

- [x] Shared `src/abi.rs` helper, Unix Bluetooth RFCOMM/L2CAP, Linux Netlink message header and inotify event header.
- [x] Unix peer decoding (`AF_INET`, `AF_INET6`, `AF_VSOCK`, `AF_NETLINK`) and Windows RFCOMM `SOCKADDR_BTH`. Excluded: `sockaddr_ll`, CAN and BSD route records already decode named fields from checked byte ranges without `unsafe`, and their lengths vary by protocol or OS. `SocketAddrArg` encoders pass a stack record's address for the duration of a callback, which is FFI lifetime establishment.
- [x] Control records (`sys::control::Header` for Unix and Windows `cmsghdr`; Linux rights keep a Linux-layout mirror Kani checks on any host), packet info, `sock_extended_err`, Unix and Windows resolver addresses, `sockaddr_ll` and `sockaddr_can` prefixes, CAN frames, the `RouteHeader` prefix, the Windows rename header, Darwin kernel events, Redox events, system addresses and test fixtures. Excluded: per-OS route message headers (OpenBSD moves `rtm_flags`), own and network-order wire formats (`handle_wire`, QUIC, TLS record framing), single scalars, kernel-shared rings, typed kernel out-buffers, engine buffer views, function-pointer transmutes and FFI lifetimes (`SocketAddrArg`, sockaddr out-parameters, `sock_filter`).
- [ ] Audit `uring.rs`, `iocp.rs`, `ioring.rs`, `rio.rs`, `pbuf.rs`, `redox_event.rs`, signals, lookup, resolve and sparse VM. Check who owns each byte while a view exists.
- [ ] Audit buffers, CPU operations, options, crypto, QUIC records and remaining tests. Check new code added since the inventory. Document exclusions in the PR.
- [ ] Sweep `src` for what Clippy cannot see: stale `#[expect]`/`#[allow]` of `indexing_slicing`, `arithmetic_side_effects`, `as_conversions` and `disallowed_*`; silent fallbacks (`unwrap_or(0)`, `unwrap_or_default()`) on values a const assert already bounds; allocation outside the ban list (`to_vec`, `to_owned`, `to_string`, `format!`, `collect`, `Vec::new` with `push`); `unwrap`, `expect`, `panic!`, `unreachable!` and runtime `assert!`; copies that a borrow could replace without a hidden cost. Apply the enforcement ladder and the conversion ranking in the [Rust guidelines](../rust-guidelines.md).
- [ ] Record the conversion ranking, the copy rule and the sweep classes in `AGENTS.md` and the Rust guidelines.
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
