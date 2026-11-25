# Toolchain adoption plan

**Planned work.** This page lists Rust and Cargo features stabilized up to
the 1.100 MSRV that charon can use, with the code they change. Nothing on
this page has shipped. Buffer allocation is planned separately in
[buffer allocation](buffer-allocation.md). Sources: the
[release notes](https://doc.rust-lang.org/stable/releases.html) and the
`#[stable]` attributes in the 1.100 standard library source. Each API and
syntax item on this page compiled under `cargo +1.100 clippy` in a scratch
crate. The Cargo items were run against this repository, as each row says.

## Adopt

| Feature | Since | Change |
| --- | --- | --- |
| `Box::into_non_null`, `Box::from_non_null` | 1.99 | Replace `Box::into_raw` followed by `unsafe { NonNull::new_unchecked(..) }` in `Heap::new` ([`buf.rs`](../src/buf.rs)) and at the four `MaybeUninit` storage sites in [`path.rs`](../src/path.rs). This removes five `unsafe` blocks. The matching `Box::from_raw` drops become `Box::from_non_null` and stay `unsafe`. `KernelPath`'s `CString::into_raw` has no `NonNull` counterpart, so it stays as it is. |
| `Layout::dangling_ptr` | 1.95 | `Heap::aligned` with zero capacity builds its pointer with `NonNull::without_provenance(align)`. `layout.dangling_ptr()` gives the same address and states the intent. |
| `[lints.cargo]` `unused_dependencies` | 1.100 | Add the table to `Cargo.toml`. On Linux, `cargo +1.100 check --all-targets` reports nothing, with and without `rayon`. Run `check-targets` and the `cfg(loom)` build before denying it. Record the policy in the same patch. |
| Dependency cooldown | Cargo 1.100 | Set `registry.global-min-publish-age` (for example `"7 days"`) and `resolver.incompatible-publish-age = "deny"` in `.cargo/config.toml`. The resolver then skips versions newer than the cooldown unless `Cargo.lock` already has them. A minimum version in `Cargo.toml` must also be older than the cooldown. With 7 days, `cargo update --dry-run` failed because `heapless = "0.9.4"` was too new. Set the bump policy with the setting, and document both next to the `deny.toml` policy. |

## Use in new code, no sweep

| Feature | Since | Where it helps |
| --- | --- | --- |
| `if let` guards on match arms | 1.95 | Arms that now nest an `if let` inside an exhaustive match. |
| `cfg_select!` | 1.95 | Items defined once per platform under paired `#[cfg]` attributes, such as the test constant `ROUTED` in [`process_pool.rs`](../src/engine/unix_tests/process_pool.rs). |
| `core::mem::DropGuard` | 1.100 | Rollback when a multi-step admission fails partway. No hand-written guard type exists today. |

## Evaluate before adopting

| Feature | Since | Condition |
| --- | --- | --- |
| `core::hint::cold_path` | 1.95 | Mark refusal branches on the submit path. Adopt only with a measured gain. The panicking helpers are already `#[cold]`. |
| `allocator_api` | 1.100 | See [buffer allocation](buffer-allocation.md#options): the `VecDeque` and fallible `*_in` constructors are still unstable. |

## Not applicable

- `!` (1.100): `Infallible` is now an alias for it, so the one use in
  [`sys/mod.rs`](../src/sys/mod.rs) is unchanged. The empty typestate
  marker enums stay, because each must be a distinct type.
- `AtomicU*::try_update` (1.95): charon uses `portable_atomic`, whose
  `fetch_update` already serves those call sites.
- `core::io::BorrowedBuf`: still unstable.
