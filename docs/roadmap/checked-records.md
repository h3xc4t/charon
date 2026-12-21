# Checked native records · #152

Complete this audit before carrier work. Follow the [conversion rules](../rust-guidelines.md)
and [ABI contract](../architecture.md). Scope includes library code and test fixtures.
A checked item means its eligible sites have been migrated or ruled out with evidence.

- [x] Shared `src/abi.rs` helper, Unix Bluetooth RFCOMM/L2CAP, Linux Netlink message header and inotify event header.
- [ ] Next, audit `src/sys/unix.rs` peer decoding and `src/sys/windows.rs` Bluetooth. Verify family, address length, endian handling and platform layout before replacing unaligned reads. Check `src/net/packet_can.rs`, `net.rs` and remaining route records alongside them.
- [ ] Audit Unix and Windows `message.rs`, Unix rights, Windows handles, `handle_wire.rs`, `control.rs` and Unix TLS. Preserve ancillary alignment, descriptor cleanup and truncated-record refusal.
- [ ] Audit `uring.rs`, `iocp.rs`, `ioring.rs`, `rio.rs`, `pbuf.rs`, `redox_event.rs`, signals, lookup, resolve and sparse VM. Check who owns each byte while a view exists.
- [ ] Audit buffers, CPU operations, options, crypto, QUIC records and remaining tests. Check new code added since the inventory. Document exclusions in the PR.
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
