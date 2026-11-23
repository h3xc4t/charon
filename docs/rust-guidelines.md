# Rust Coding & Architecture Guidelines

A portable guide for Rust repositories (`no_std` firmware, host tools, services). It carries
over the rules of a gnu23 C codebase built around explicit contracts, caller-owned memory,
table-driven behaviour and independent verification. Rust can enforce much of what C could
only document, so most rules here move **up** the enforcement ladder.

- **Toolchain:** edition 2024. The language floor is **1.100**, which enables stabilized
  language and library features through Rust 1.100 (`if let` chains and match guards, Rust 2024
  match ergonomics, `core::cfg_select!`, inferred const-generic `_`, stabilized `!`, bit-wise
  integer/`NonZero` methods, `core::mem::DropGuard`, `core::range` `Copy` ranges,
  `core::alloc::Allocator`, `bool::ok_or`/`toggle`, `Option`/`Result::map_or_default`, and
  `core::assert_matches!`). Verified on rustc/clippy **1.100**.
- **Verification:** the code blocks are excerpts from a `#![no_std]` crate. That crate passes
  `cargo clippy --all-targets --all-features -- -D warnings`, `cargo fmt --check` and
  `cargo test` in dev and release under exactly the §2 baseline. It includes the
  `compile_fail` doctests shown. Excerpts leave out `#[must_use]`, `# Errors` docs and
  unrelated methods to save space. `// ...` marks bodies that were elided. Prose rules
  without a code block are guidance and were not compiled.
- **Crate versions checked:** `thiserror 2`, `bitflags 2`, `bitbybit 2` + `arbitrary-int 2`,
  `zerocopy 0.8`, `bumpalo 3` (`collections`), `heapless 0.9`, `portable-atomic 1`, `fixed 1.30+`,
  `ultraviolet 0.10`, `serde 1` and `defmt 1` (both optional), all with
  `default-features = false` (`fixed 1.31+` requires Rust >= 1.93 and builds cleanly under the
  1.100 floor).
- **Sources:** besides the C codebase, the API, unsafe, semver, feature and testing rules draw
  on *Rust for Rustaceans* (Gjengset). Where it differs from this guide, the guide wins in three
  places: every truthful trait is still derived, `#[must_use]` stays broad, and
  `unwrap`/`expect` stay denied.
- **Adopting:** copy §2 into `Cargo.toml` / `clippy.toml` / `rustfmt.toml`, then follow the rest.
  Per-repo documents can override any rule, but must say why.

---

## 1. The Enforcement Ladder

Every invariant goes on the **highest rung that can hold it**:

```
type system  >  const evaluation  >  lint  >  unit test  >  debug_assert  >  runtime error
```

| Rung | Mechanism | Fails at | Use for |
|---|---|---|---|
| **Type system** | newtypes, typestate, sealed traits, `NonZero*`, branded lifetimes, `&`/`&mut`, `Send`/`Sync`, exhaustive `match` | `cargo check` | States, protocols, units, ownership, nullability, "this was validated" |
| **Const evaluation** | `const _: () = assert!(..)`, associated-const asserts, `const { }` blocks, `const fn` tables | `cargo build` (monomorphisation) | Sizes, capacities, layout, table shape and table invariants |
| **Lint** | rustc + clippy `deny` set, `disallowed_*` | `cargo clippy` | Banned constructs: panics, `as`, unchecked arithmetic, allocation, undocumented `unsafe` |
| **Unit test** | `#[test]`, doctests incl. `compile_fail`, property tests, mutation testing | `cargo test` | Behaviour against a reference model; proving rejected code stays rejected |
| **`debug_assert!`** | internal consistency checks | debug runs | Invariants the types already imply but that a bug elsewhere could break. Never input validation |
| **Runtime error** | `Result<T, E>` / `Option<T>` | production | Anything that depends on input, hardware, or the environment |

Two consequences:

- Moving a check **down** the ladder needs a stated reason (a comment, or `reason = ".."` on an
  `#[expect]`).
- `panic!` is not a rung. It is a last resort for "the program's own invariants are broken" (§5.3).

---

## 2. Project Baseline (copy into every repo)

### 2.1 `Cargo.toml`

```toml
[package]
edition = "2024"
rust-version = "1.100"

[lints.rust]
unsafe_code = "deny"                  # opt in per module with #![allow(unsafe_code, reason = "..")]
unsafe_op_in_unsafe_fn = "deny"
missing_debug_implementations = "warn"
unreachable_pub = "warn"
unused_must_use = "deny"
private_bounds = "deny"               # guarantees the sealed pattern in §3.2 is leak-free
private_interfaces = "deny"
unused_qualifications = "warn"
trivial_numeric_casts = "warn"
missing_copy_implementations = "warn"   # §18: plain values must be Copy, tokens must say why not

[lints.clippy]
pedantic = { level = "warn", priority = -1 }
# §5 panics
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
todo = "deny"
unimplemented = "deny"
unreachable = "deny"
indexing_slicing = "deny"
string_slice = "deny"
get_unwrap = "deny"
missing_panics_doc = "deny"
let_underscore_must_use = "deny"
# §7 arithmetic and casts
arithmetic_side_effects = "deny"
as_conversions = "deny"
cast_possible_truncation = "deny"
cast_sign_loss = "deny"
cast_possible_wrap = "deny"
float_cmp = "deny"
# §12 unsafe
undocumented_unsafe_blocks = "deny"
multiple_unsafe_ops_per_block = "deny"
mem_forget = "deny"
# §8 allocation (types/methods listed in clippy.toml)
disallowed_types = "deny"
disallowed_methods = "deny"
large_stack_arrays = "warn"
large_types_passed_by_value = "warn"
rc_buffer = "warn"
# §13 core first
std_instead_of_core = "warn"
std_instead_of_alloc = "warn"
alloc_instead_of_core = "warn"
# §6 flat control flow
manual_let_else = "warn"
collapsible_if = "warn"
excessive_nesting = "warn"            # threshold in clippy.toml
wildcard_enum_match_arm = "warn"      # §3.7: no `_` arm on your own enums
# hygiene
exit = "deny"
dbg_macro = "deny"
print_stdout = "warn"
print_stderr = "warn"
missing_errors_doc = "warn"
missing_const_for_fn = "warn"
must_use_candidate = "warn"
needless_pass_by_value = "warn"
module_name_repetitions = "allow"

[lints.rustdoc]
broken_intra_doc_links = "deny"
private_intra_doc_links = "deny"

[profile.release]
overflow-checks = true    # bare `+` that slips past the lint still never wraps silently
panic = "abort"           # a panic is a bug, not control flow; no unwinding tables
lto = "fat"
codegen-units = 1

[profile.dev]
overflow-checks = true
```

Some projects set `overflow-checks = false` in release for speed. They then have to
prove that `arithmetic_side_effects` is clean, because a bare `+` would wrap silently.

### 2.2 `clippy.toml`

```toml
excessive-nesting-threshold = 3

# Float/SIMD math types cannot overflow-panic, so their operators are allowed.
# `fixed` operators stay flagged: they panic on overflow (§17.1).
arithmetic-side-effects-allowed = [
    "ultraviolet::Vec3", "ultraviolet::Vec3x4", "ultraviolet::Rotor3", "ultraviolet::Rotor3x4",
    "ultraviolet::Mat4",
]

# Tests may panic: a failing assertion IS the test result.
allow-unwrap-in-tests = true
allow-expect-in-tests = true
allow-panic-in-tests = true
allow-indexing-slicing-in-tests = true
allow-dbg-in-tests = true

disallowed-types = [
    { path = "alloc::boxed::Box", reason = "heap allocation: use caller-owned storage, an arena or a slab" },
    { path = "alloc::vec::Vec", reason = "heap allocation: use [T; N], heapless::Vec or bumpalo::collections::Vec" },
    { path = "alloc::string::String", reason = "heap allocation: use heapless::String<N> or &str" },
    { path = "alloc::rc::Rc", reason = "shared ownership: use indices or handles" },
    { path = "alloc::sync::Arc", reason = "shared ownership: use scoped threads or statics" },
    { path = "std::collections::HashMap", reason = "heap + RandomState: use heapless::FnvIndexMap or a sorted array" },
]
disallowed-methods = [
    { path = "std::process::exit", reason = "skips destructors; return an error from main" },
    { path = "core::mem::forget", reason = "leaks; use ManuallyDrop with a SAFETY comment" },
    { path = "alloc::boxed::Box::leak", reason = "leaks; reserve statics instead" },
]
```

- The `alloc::` paths also match `std::vec::Vec`, `std::string::String` and the others,
  because `std` re-exports them. This was verified in a plain `std` crate.
- A host tool or service that really needs `Vec`/`String` removes those entries in **its own**
  `clippy.toml`, with a comment. A library keeps them.
- The `allow-*-in-tests` keys do **not** cover `arithmetic_side_effects` or `disallowed_types`.
  Tests use `wrapping_add` etc. and collect into `heapless::Vec`, or put one `#[expect(..)]`
  with a reason on the `mod tests`.

### 2.3 `rustfmt.toml`

```toml
edition = "2024"
max_width = 100
use_small_heuristics = "Max"
imports_granularity = "Module"       # nightly rustfmt; ignored on stable
group_imports = "StdExternalCrate"   # nightly rustfmt; ignored on stable
```

### 2.4 Exceptions

Write every exception as `#[expect(lint, reason = "...")]`. Use `#[allow]` only on a whole
module. `expect` fails once the exception is no longer needed, so stale exceptions cannot pile up.

Lints that fire inside code generated by a proc macro cannot be silenced by an attribute on
the annotated item. `#[expect]` placed above `#[bitfield]` stays unfulfilled, for example. Put
such items in a small submodule with `#![allow(lint, reason = "<crate>-generated ...")]` and
re-export them (§11.3).

---

## 3. Type System First

### 3.1 Newtypes and distinct units

- Each unit, id or domain gets its own `#[repr(transparent)]` newtype: `SensorId(u8)`,
  `Millis(u32)`, `MilliCelsius(i32)`. Never pass bare `u32` for two adjacent parameters that a
  caller could swap.
- Keep fields private. Constructors validate; getters return by value. If you hold the type,
  the invariant held when it was built.
- Use `NonZeroU16` (`NonZero<T>`, including `NonZero<char>`, `1.89`) for lengths, divisors,
  characters and ids that cannot be zero. They remove a check, and the niche makes
  `Option<NonZeroU16>` the same size as `u16`. Dividing a `u32` by a `NonZeroU32` (`total / items`)
  passes `arithmetic_side_effects` without a check, and `NonZero` also provides `const fn`
  `div_ceil` (`1.92`), bit ops (`lowest_one`, `highest_one`, `isolate_lowest_one`,
  `isolate_highest_one`, `bit_width`, `1.97`), and `from_str_radix` (`1.98`).
- Store half-open or closed bounds in `Copy` types using `core::range::{Range, RangeInclusive,
  RangeFrom}` (`1.95–1.98`, decoupled from `Iterator` so the range itself implements `Copy`).
- Wrap intentional semantics in the type: `Wrapping<u32>` for ticks and `Saturating<u16>` for
  measurements (§7).

### 3.2 Typestate with empty enums and sealed marker traits

States are **uninhabited enums**. They are zero-sized and can never be constructed, so they
exist only as type parameters. A **sealed** trait hierarchy closes the set of states. Narrower
marker traits pick out the subsets that a generic `impl` accepts.

To avoid the "private trait in public interface" problem, use a `pub` trait inside a
**private module**. The public marker traits use it as a supertrait, and every generic `impl`
is bounded on the **public** marker. Downstream crates can name and use the bounds, but they
cannot implement them, and `private_bounds`/`private_interfaces` stay clean.

```rust
use core::marker::PhantomData;

mod sealed {
    /// Public trait in a private module: usable as a supertrait, unnameable outside the crate.
    pub trait Sealed {}
}

/// Every state of a `Link`. Sealed: the set is closed.
pub trait State: sealed::Sealed {}
/// The subset of states in which a baud rate exists.
pub trait Configured: State {}

// Tags derive the full set (§18.3): derives on `Link<S>`-like containers then never fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum Closed {}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum Ready {}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum Open {}

impl sealed::Sealed for Closed {}
impl sealed::Sealed for Ready {}
impl sealed::Sealed for Open {}
impl State for Closed {}
impl State for Ready {}
impl State for Open {}
impl Configured for Ready {}
impl Configured for Open {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum LinkError {
    #[error("baud rate {0} outside 1200..=921600")]
    BaudOutOfRange(u32),
}

#[derive(Debug)]
pub struct Link<S: State> {
    id: u16,
    baud: u32,
    _state: PhantomData<fn() -> S>, // covariant; Send + Sync regardless of S
}

impl<S: State> Link<S> {                     // every state
    #[must_use]
    pub const fn id(&self) -> u16 { self.id }

    const fn transition<T: State>(self) -> Link<T> {
        Link { id: self.id, baud: self.baud, _state: PhantomData }
    }
}

impl<S: Configured> Link<S> {                // only the Configured subset
    #[must_use]
    pub const fn baud(&self) -> u32 { self.baud }
}

impl Default for Link<Closed> {
    fn default() -> Self { Self::new() }
}

impl Link<Closed> {
    #[must_use]
    pub const fn new() -> Self { Self { id: 0, baud: 0, _state: PhantomData } }

    /// # Errors
    /// Out-of-range baud: the unchanged link comes back with the error.
    pub fn configure(mut self, baud: u32) -> Result<Link<Ready>, (Self, LinkError)> {
        if !(1200..=921_600).contains(&baud) {
            return Err((self, LinkError::BaudOutOfRange(baud)));
        }
        self.baud = baud;
        Ok(self.transition())
    }
}

impl Link<Ready> {
    #[must_use]
    pub const fn open(self) -> Link<Open> { self.transition() }
}

impl Link<Open> {
    #[must_use]
    pub const fn send(&self, bytes: &[u8]) -> usize { bytes.len() }
    #[must_use]
    pub const fn close(self) -> Link<Closed> { self.transition() }
}
```

Rules:

- **Transitions consume `self`.** The old state is gone, so the compiler rules out
  use-after-transition.
- **A failed transition returns ownership** (`Err((self, e))`) so the caller can retry.
- **Choose the variance on purpose** (§3.5). `PhantomData<fn() -> S>` is covariant and does not
  affect auto traits. `PhantomData<S>` would make `Link<S>: Send` depend on `S`.
- **Use typestate for protocols checked at compile time.** That means build sequences, driver
  init order and required builder fields. Use an enum plus a table (§9.2) for state that changes
  at **run time** in response to events.
- **Prove the boundaries with doctests** that run as a separate crate:

````rust
//! ```compile_fail,E0277
//! struct Mine;
//! impl mycrate::State for Mine {}            // cannot add a state: Sealed is unnameable
//! ```
//! ```compile_fail,E0599
//! let _ = mycrate::Link::new().send(&[1]);   // `send` exists only on Link<Open>
//! ```
//! ```
//! use mycrate::{Link, Configured};
//! fn baud<S: Configured>(l: &Link<S>) -> u32 { l.baud() }   // bounds ARE nameable downstream
//! ```
````

On stable, rustdoc does **not** check the error code after `compile_fail`. A doctest marked
`E0308` that fails with E0599 still passes (this was verified on 1.100). The code only
documents which error you expect. Where the *reason* for the failure matters, use `trybuild`,
which compares the full compiler output against a committed `.stderr` file.

### 3.3 Required fields: a typestate builder instead of runtime presence flags

C can only check "was this field set?" at run time. In Rust, encode presence in the builder's
type parameters (`Builder<Missing, Set>`) so that `build()` exists only on `Builder<Set, Set>`.
`bitbybit::bitfield`'s generated `builder()` already does this: `build()` will not compile until
every field has been set (§11.3).

### 3.4 Branded indices (invariant-lifetime proof of a bounds check)

An index checked against one container can be proven valid **for that container only**. The
container passes a fresh, invariant lifetime brand to a higher-ranked closure:

```rust
use core::marker::PhantomData;

/// `fn(&'id ()) -> &'id ()` is invariant in `'id`: two brands can never unify.
type Brand<'id> = PhantomData<fn(&'id ()) -> &'id ()>;

#[derive(Debug, Clone, Copy)]
pub struct Index<'id> { raw: usize, _brand: Brand<'id> }

#[derive(Debug)]
pub struct Table<'id, 'a, T> { items: &'a [T], _brand: Brand<'id> }

impl<'a, T> Table<'_, 'a, T> {
    /// Each call gets a fresh, unnameable `'id`.
    pub fn scope<R>(items: &'a [T], f: impl for<'id> FnOnce(Table<'id, 'a, T>) -> R) -> R {
        f(Table { items, _brand: PhantomData })
    }
}

impl<'id, T> Table<'id, '_, T> {
    /// The only bounds check.
    #[must_use]
    pub const fn check(&self, raw: usize) -> Option<Index<'id>> {
        if raw < self.items.len() {
            return Some(Index { raw, _brand: PhantomData });
        }
        None
    }

    /// The brand proves `i` was checked against this table.
    #[must_use]
    pub fn get(&self, i: Index<'id>) -> &T {
        match self.items.get(i.raw) {
            Some(v) => v,
            None => unreachable_by_brand(),
        }
    }
}

#[expect(clippy::panic, reason = "unreachable: Index<'id> exists only for in-range values")]
#[cold]
fn unreachable_by_brand() -> ! { panic!("branded index out of range") }
```

If you use an index from table `a` on table `b`, compilation fails with E0521, "`'id` is
invariant".

What this buys you is an **infallible signature**: `get` returns `&T`, not `Option<&T>`, so the
"impossible" error case is not pushed onto every caller. The `.get()` inside still checks at
run time, but the branch can never be taken. Only remove that check with `get_unchecked`, and
only in an `unsafe` boundary module where the brand is the `SAFETY` argument, after measuring
that it matters. Where callers can reasonably handle `None`, a plain `.get()` is the right rung.

### 3.5 PhantomData and variance cheat sheet (Rustonomicon, "Subtyping and Variance")

| Marker | Variance in `T` | Drop check owns `T`? | Auto traits follow `T`? | Use for |
|---|---|---|---|---|
| `PhantomData<T>` | covariant | yes | yes | logically owns a `T` |
| `PhantomData<fn() -> T>` | covariant | no | no (always `Send + Sync`) | typestate tags, "produces `T`" |
| `PhantomData<fn(T)>` | contravariant | no | no | "consumes `T`" (rare) |
| `PhantomData<fn(T) -> T>` | **invariant** | no | no | brands, typed ids that must not coerce |
| `PhantomData<*const T>` | covariant | no | **`!Send + !Sync`** | opt out of thread-safety |
| `PhantomData<&'a ()>` | covariant in `'a` | — | — | borrow a lifetime without storing a reference |

### 3.6 Zero-sized proof tokens

A value of a ZST with a private field is a **capability**. `Uart0::take() -> Option<Uart0>`
returns the token at most once, through an atomic swap (§12.2). Functions that need the
peripheral take the token, so the type system enforces "initialised once" and "exclusive
access". The same works for "the scheduler has started" (`SchedulerRunning`) or "interrupts
are disabled" (`CriticalSection<'cs>`, as in the `critical-section` crate).

### 3.7 Exhaustiveness

- `match` on your own enums with **no `_` arm**, so adding a variant breaks every site that
  must handle it (lint: `wildcard_enum_match_arm`).
- Mark public enums and error types `#[non_exhaustive]`. That forces downstream crates to have a
  `_` arm, so adding a variant is not a breaking change.
- **Destructure infallible variants with `!` (`Rust >= 1.100`).** The never type `!` is stable:
  `let Ok(v) = res;` on `Result<T, !>` compiles irrefutably with no `unwrap` and no dead `Err` arm,
  and `Result<T, !>` / `ControlFlow<!, T>` inherit `#[must_use]` from `T` (`1.97`).
- Don't write `if kind == X` chains. Either `match` exhaustively or index a table (§9.2).

---

## 4. Const Evaluation

### 4.1 Free constants

```rust
pub const FRAME_LEN: usize = 64;
pub const HEADER_LEN: usize = 8;
pub const ZERO_FRAME: [u8; FRAME_LEN] = [0; _];   // `_` infers const array length (1.89)
const _: () = assert!(FRAME_LEN > HEADER_LEN, "frame must hold a header");
const _: () = assert!(FRAME_LEN.is_power_of_two(), "FRAME_LEN must be a power of two");
const _: () = assert!(size_of::<u32>() == 4);
```

### 4.2 Const generics: force the assertion to evaluate

`const _` cannot see generic parameters. An associated const that asserts on `N` is evaluated
**only if it is referenced**. If nothing references it, `Buf::<0>` compiles without a word (this
was verified). Reference it from every constructor:

```rust
#[derive(Debug)]
pub struct Ring<T, const N: usize> { buf: [Option<T>; N], head: usize, len: usize }

impl<T, const N: usize> Ring<T, N> {
    const VALID: () = assert!(N > 0 && N.is_power_of_two(), "N must be a nonzero power of two");
    const MASK: usize = N - 1;

    #[must_use]
    pub const fn new() -> Self {
        let () = Self::VALID;               // forces evaluation per instantiation
        Self { buf: [const { None }; N], head: 0, len: 0 }
    }
}
```

`Ring::<u8, 3>::new()` now fails `cargo build` with E0080 and prints your message.
**`cargo check` does not catch it**, because monomorphised consts are evaluated only during
code generation. `cargo build`, `cargo clippy` and `cargo test` do catch it (verified). CI
must run one of them, not only `check`.

For a one-off check inside a generic function, use an inline const block:

```rust
pub const fn chunk_count<const LANES: usize>(len: usize) -> usize {
    const { assert!(LANES > 0, "LANES must be nonzero") };
    len.div_ceil(LANES)
}
```

Assert in the const context. Don't add a `debug_assert!` for the same condition: it would only
run if the const had failed to catch it.

### 4.3 `const fn` and const tables

- Make every function `const fn` when it can be (`missing_const_for_fn`). Under Rust 1.100,
  `const` evaluation also covers `Result::flatten` (`1.89`), `NonNull::{from_ref, from_mut}` and
  provenance helpers (`1.89`), `TypeId::of` (`1.91`), `slice::{as_array, as_mut_array,
  array_windows}` (`1.93–1.94`), `Layout::{repeat, repeat_packed, extend_packed, dangling_ptr,
  for_value_raw}` (`1.95`, `1.99`), `ControlFlow::{continue_ok, break_ok}` (`1.96`),
  `bool::{ok_or, ok_or_else, toggle}` (`1.98–1.100`), `DropGuard::{new, dismiss}` (`1.100`),
  `UnsafeCell` accessors (`1.100`), `core::hint::cold_path` (`1.95`), and all integer/bit
  methods (§7, §16.1). Tables built from `const fn` are checked at compile time and placed in
  flash/`.rodata`.
- Check table invariants in a `const _: () = { .. }` block with a `while` loop (`for` is not yet
  usable in const). Checks like "every state has a `Stop` transition to `Idle`" become build
  errors.
- Rust has no exact equivalent of GNU `[[gnu::const]]`/`[[gnu::pure]]`. `const fn` is the
  nearest one. It promises compile-time evaluability, not purity at run time.
- Use `static` for large tables, so there is one copy at one address. Use `const` for small
  values that are inlined.

---

## 5. Errors, Options and Panics

### 5.1 Error types with `thiserror`

- Each module, or each layer of a protocol, gets **one error enum**. Variants carry the data
  needed to diagnose the error (`Truncated { need, have }`), not strings.
- Public error enums are `#[non_exhaustive]` and derive `Debug` (and `Clone, Copy, PartialEq,
  Eq` when they can, so tests can compare).
- Use `#[from]` only for *wrapping*, where a lower layer's error becomes one variant of the
  higher layer's. Never collapse to `Box<dyn Error>` or `anyhow` in a library. Binaries may use
  `anyhow` at `main` if allocation is allowed there.
- Don't use `String` payloads: they allocate and can't be matched on.

```rust
#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseError {
    #[error("input truncated: need {need} bytes, have {have}")]
    Truncated { need: usize, have: usize },
    #[error("unsupported version {0}")]
    Version(u8),
    #[error("length field {0} is zero")]
    ZeroLength(u16),
    #[error("checksum mismatch: computed {computed:#06x}, stored {stored:#06x}")]
    Checksum { computed: u16, stored: u16 },
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    #[error("bad record header")]
    Header(#[from] ParseError),
    #[error("no slot free")]
    Full,
}
```

### 5.2 `Option` or `Result`

| Situation | Return |
|---|---|
| Absence is normal and there is only one reason (lookup miss, empty queue) | `Option<T>` |
| More than one way to fail, or the caller must react differently | `Result<T, E>` with a `thiserror` enum |
| A fallible insert must give the value back | `Result<(), T>` or `Result<H, (T, E)>` |
| A component needs resources from its caller | an event enum (§8.4), not an error |

Mark every fallible function or value-returning constructor `#[must_use]`. `Result` already is
`#[must_use]`, so put the attribute on bare values and builders. Name `# Errors` in the docs.

### 5.3 Panic policy

Lints deny `unwrap`, `expect`, `panic!`, `todo!`, `unimplemented!`, `unreachable!` and
indexing/slicing (§2.1). That leaves:

| Instead of | Write |
|---|---|
| `v[i]`, `&s[a..b]` | `v.get(i)?`, `s.get(a..b).ok_or(E::Truncated)?`, `split_first_chunk::<N>()`, `as_array::<N>()` (`1.93`), `array_windows::<N>()` (`1.94`), `element_offset` (`1.94`) / `subslice_range` (`1.98`) |
| `x.unwrap()` | `let Some(x) = x else { return Err(..) };`, `x.ok_or(E::..)?`, or `let Ok(x) = inf;` on `Result<T, !>` (`1.100`) |
| `.map(..).unwrap_or_default()` | `x.map_or_default(..)` on `Option` / `Result` (`1.98`) |
| `assert!(n > 0)` on a constant | `const { assert!(..) }` / associated-const assert (§4.2) |
| `assert!(input_ok)` | `input_ok.ok_or(E::..)?` / `ok_or_else(|| ..)?` (`1.98`) or `if !input_ok { return Err(..) }` |
| `a + b` on sizes | `a.checked_add(b).ok_or(E::Overflow)?` (§7) |
| `expect("checked above")` | restructure so the check *produces* the value (`let-else`, `NonZero::new`, branded index, `!`) |
| `if !matches!(v, P)` + `panic!` (tests / debug) | `core::assert_matches!(v, P)` / `core::debug_assert_matches!(v, P)` (`1.96`) |

A panic is acceptable **only** when all of these hold:

1. it marks a broken internal invariant that types and const evaluation cannot express;
2. the location carries `#[expect(clippy::panic /* or indexing_slicing */, reason = "...")]`
   that states why the invariant holds;
3. it sits in a `#[cold]` `-> !` helper (§3.4) or a one-line typed wrapper (`PerKey`, §9.2), so
   the `expect` covers one line, not a whole function.

Use `debug_assert!` and `core::debug_assert_matches!` (`1.96`) for invariants that already
hold by construction, as cheap tripwires for bugs elsewhere (`debug_assert!(ok, "SoA columns out
of sync")`). They never validate input, and the release build must be correct without them. Mark
rare error/recovery slow paths with `core::hint::cold_path()` (`1.95`) rather than splitting hot
functions unnecessarily.

### 5.4 Transactional failure

If a fallible operation fails, it leaves `self`, its outputs and its cursors **unchanged**:
validate everything first, then commit. Returning ownership on failure (`Err(value)`,
`Err((self, e))`) means a retry needs no clone.

---

## 6. Flat Control Flow

- **Use early return by default.** Validate and leave at the top, so the happy path stays one
  indent deep.
- **`bool::ok_or` / `ok_or_else` (`1.98`) + `?`** guard boolean preconditions in one line
  (`(version == 1).ok_or(ParseError::Version(version))?;`). Use **`bool::toggle()` (`1.100`)**
  instead of `flag = !flag`.
- **`let ... else`** unpacks or returns, replacing `match`/`if let` plus `unwrap` (lint:
  `manual_let_else`).
- **`if let` and `while let` chains** (edition 2024) replace nested `if let`/`if` towers (lint:
  `collapsible_if`).
- **`if let` match guards** (`1.95`), including chained guards (`Pat if let Some(x) = expr && cond => ...`),
  flatten `match` arms that otherwise open with nested `if let`. Keep every crate-enum `match`
  exhaustive by following guarded arms with the unguarded variant arm rather than `_`.
- **Destructuring and Rust 2024 match ergonomics:**
  - Prefer direct pattern destructuring over temporary bindings or index chains: `split_first_chunk::<N>()`,
    `slice::as_array::<N>()` (`1.93`), `slice::array_windows::<N>()` (`1.94`, e.g.,
    `for &[a, b] in xs.array_windows::<2>()`), `strip_circumfix` (`1.98`), and `trim_prefix` /
    `trim_suffix` (`1.100`).
  - Rely on edition 2024 match ergonomics: omit redundant `ref`/`ref mut` when matching `&T`/`&mut T`;
    explicit `&`/`&mut` patterns peel one reference layer cleanly; `mut x` inside a match-ergonomics
    binding preserves the reference binding mode; and `&mut` bindings cannot arise implicitly
    behind `&`.
  - Destructure infallible `Result<T, !>` irrefutably (`let Ok(v) = res;`, `1.100`).
- **Compact combinators and `cfg`:** use `?` with `ok_or`/`ok_or_else`/`map_err`,
  `Option`/`Result::map_or_default` (`1.98`), `is_some_and`/`is_none_or`, `Result::flatten`
  (`const` `1.89`), `ControlFlow::{continue_ok, break_ok}` (`1.96`), `Peekable::{next_if_map,
  next_if_map_mut}` (`1.94`), and `core::cfg_select!` (`1.95`) instead of mutually exclusive
  `#[cfg(...)]` ladders.
- Nesting is limited to 3 blocks, enforced by `excessive_nesting` with
  `excessive-nesting-threshold = 3`. Closures count: a `thread::scope` body with a `spawn`
  closure containing a loop already reaches the limit. Deeper than that, extract a named
  function (the producer and consumer in §10) or a table.

```rust
/// Every failure is an early return; the happy path stays at one indent.
pub fn parse_record(bytes: &[u8]) -> Result<Record<'_>, ParseError> {
    let Some((&[version, hi, lo], rest)) = bytes.split_first_chunk::<3>() else {
        return Err(ParseError::Truncated { need: 3, have: bytes.len() });
    };
    (version == 1).ok_or(ParseError::Version(version))?;
    let raw = u16::from_be_bytes([hi, lo]);
    let len = NonZeroU16::new(raw).ok_or(ParseError::ZeroLength(raw))?;
    let need = usize::from(len.get());
    let Some(payload) = rest.get(..need) else {
        return Err(ParseError::Truncated { need, have: rest.len() });
    };
    Ok(Record { len, payload })
}

/// Exhaustive match with an `if let` guard, `array_windows`, and `map_or_default`.
pub fn first_adjacent_sum(bytes: &[u8], enabled: bool) -> u16 {
    match (enabled, parse_record(bytes)) {
        (true, Ok(rec))
            if let Some(pair) = rec.payload.array_windows::<2>().find(|[a, b]| a == b) =>
        {
            u16::from(pair[0]).wrapping_add(u16::from(pair[1]))
        }
        (true, Ok(_)) | (false, _) => 0,
        (true, Err(_)) => bytes.as_array::<2>().map_or_default(|&[a, _]| u16::from(a)),
    }
}
```

**Const correctness, translated.** Bindings are immutable by default, so keep `mut` to the
smallest scope. Freeze a value after building it by shadowing it (`let v = v;`). Take
`&T` unless you mutate. Take `&mut T` only for the duration of the mutation. `&mut` is Rust's
`restrict`, and the borrow checker enforces it.

---

## 7. Explicit Arithmetic Semantics

Every operation that can leave its type's range names its behaviour. The lints
`arithmetic_side_effects` and `as_conversions` make the bare forms build errors.

| Intent | Rust |
|---|---|
| Sizes, offsets, untrusted input | `checked_add/sub/mul/div/rem/shl` → `Option`, then `?` / `ok_or` |
| Counters, ticks, hashes (wrap by design) | `Wrapping<T>` type or `wrapping_*` methods |
| Measurements, actuator outputs (clamp by design) | `Saturating<T>` type or `saturating_*` methods |
| Need the carry/borrow / wide multiply | `overflowing_*`, `carrying_add`, `borrowing_sub`, `carrying_mul`, `carrying_mul_add` (`1.91`, `const`) |
| Mixed-sign unsigned arithmetic | `checked_sub_signed`, `wrapping_sub_signed`, `saturating_sub_signed`, `overflowing_sub_signed` (`1.90`, `const`); `checked_signed_diff` (`1.91`, `const`) |
| Division / ceil by a nonzero divisor | `T / NonZeroT` (no check, no lint); `NonZero::div_ceil` (`1.92`, `const`) |
| Narrowing, sign change, wire `bool` | `T::try_from(x)?` (incl. `bool::try_from(raw_u8)`, `1.95`), never `as` |
| Widening | `u32::from(x_u16)`, `usize::from(u16)` |
| Bit-pattern sign reinterpretation | `cast_signed()` / `cast_unsigned()` |
| Midpoint, abs-diff | `midpoint`, `abs_diff`, `unsigned_abs` |
| Wrapping comparison of ticks | `b.wrapping_sub(a).cast_signed() > 0`, behind one named fn |
| Float → int | `f.is_finite()` check first, then a checked conversion fn. Never `as` (it saturates silently) |
| Enum discriminant → `usize` | one `#[expect(clippy::as_conversions)]` helper per enum (§9.2) |

```rust
/// Sizes from untrusted input: checked; `None` on overflow.
pub const fn frame_bytes(count: u32, stride: u32, header: u32) -> Option<u32> {
    let Some(body) = count.checked_mul(stride) else { return None };
    body.checked_add(header)
}

/// Ticks wrap by design: the type says so, and comparison has one home.
pub struct Tick(pub Wrapping<u32>);
impl Tick {
    pub const fn is_before(self, other: Self) -> bool {
        other.0.0.wrapping_sub(self.0.0).cast_signed() > 0
    }
}
```

- Inside `const` contexts, `as` is still sometimes the only spelling. Prefer a literal bound
  (`N <= 1 << 16`) over `u16::MAX as usize`.
- Prefer integer or fixed-point units (`MilliCelsius(i32)`, Q16.16 newtypes) over `f32` in ISRs
  and anywhere results must match bit for bit across targets.
- Compute in the natural width and store narrow with `try_from`. Don't widen to 64 bits on
  32-bit targets in hot code without measuring first.
- Avoid `strict_*` (`1.91` — panics on overflow in release too) outside tests; restrict
  `unchecked_{neg,shl,shr}` (`1.93`) to `unsafe` blocks with a `SAFETY` proof; and never use
  `f32`/`f64::algebraic_*` (`1.98`) in deterministic or reference-checked paths.

---

## 8. Memory and Allocation

### 8.1 Layers

```
core            no allocation: fixed arrays, slices, const generics      <- libraries live here
  + heapless    fixed-capacity Vec/String/Deque/IndexMap/spsc in the type
  + bumpalo     one reservation at start-up, bump allocation, O(1) reset
alloc / std     only at the edges (CLI parsing, host tools), never on hot or periodic paths
```

- Libraries are `#![no_std]`. Gate `alloc`/`std` behind cargo features that are **off** by
  default.
- `clippy.toml` `disallowed-types` bans `Box`, `Vec`, `String`, `Rc`, `Arc` and `HashMap` (§2.2).
  The allocating types that are allowed have different paths
  (`bumpalo::collections::Vec`, `heapless::Vec`), so every heap use is explicit and greppable.
- No allocation after start-up. Start-up code reserves memory once (static arrays first, one
  arena reservation if needed) and hands out `&mut [T]` or typed handles.

### 8.2 Caller-owned storage and capacity in the type

- Take buffers from the caller (`out: &mut [u8]`, `scratch: &mut [T; N]`). Return the number of
  bytes written, or an error that reports how much is needed.
- Capacity is a const generic or the caller's slice length. Running out is a return value
  (`Err(Full)`, `Err(value)`), never a panic, truncation or hidden fallback.
- Provide `const fn *_bound(input_len) -> Option<usize>` helpers for worst-case sizes. Build
  custom caller-owned, arena or slab allocators against `core::alloc::Allocator` (`1.100`) and
  compute packed/repeated layouts with `const` `Layout::{repeat, repeat_packed, extend_packed,
  dangling_ptr}` (`1.95`) and `Layout::for_value_raw` (`1.99`). Format integers without
  allocating via `core::fmt::NumBuffer` and `{integer}::format_into` (`1.98`).
- When a `Vec` really is used (host side), call `try_reserve`/`try_reserve_exact` and handle
  `TryReserveError`.
- `large_stack_arrays` warns above 16 KiB. Put big buffers in `static`s or the start-up
  reservation, not on task stacks.

### 8.3 Arenas (`bumpalo`) and slabs

Choose by lifetime:

| Lifetime | Storage |
|---|---|
| process | in a binary: `static` / `static` + `OnceLock` / start-up reservation; in a library: a control block the caller allocates and passes (§10) |
| frame, request, decoded file | `bumpalo::Bump` with `reset()` (O(1), and the borrow checker proves nothing outlives it) |
| many same-size objects, individual lifetimes | fixed-capacity slab with **generational handles** |
| variable sizes and lifetimes | buddy/page allocator over a reserved region. Never a general-purpose heap |

```rust
use bumpalo::Bump;

#[derive(Debug)]
pub struct FrameScratch { bump: Bump }

impl FrameScratch {
    /// The one heap allocation, made at start-up. The first chunk may round up. Capping the
    /// limit at the bytes already allocated forbids any further chunk.
    pub fn try_with_capacity(bytes: usize) -> Result<Self, bumpalo::AllocErr> {
        let bump = Bump::try_with_capacity(bytes)?;
        bump.set_allocation_limit(Some(bump.allocated_bytes()));
        Ok(Self { bump })
    }

    /// `None` when this frame's budget is exhausted.
    pub fn labels<'b>(&'b self, ids: &[u16]) -> Option<&'b [u16]> {
        let mut v = bumpalo::collections::Vec::new_in(&self.bump);
        v.try_reserve_exact(ids.len()).ok()?;
        v.extend(ids.iter().map(|&id| id.wrapping_mul(2)));
        Some(v.into_bump_slice())
    }

    pub fn reset(&mut self) { self.bump.reset(); }  // &mut: no outstanding borrows possible
}
```

**bumpalo gotchas (verified against 3.20):**

- `set_allocation_limit` is enforced only when a **new chunk** is allocated.
- A limit **below** `allocated_bytes()` counts as **no limit**, so `Some(0)` after
  `with_capacity` does nothing. Cap it at `allocated_bytes()`.
- Use the `try_*` methods (`try_with_capacity`, `try_alloc`, `try_reserve`); the plain ones abort
  on failure.
- `Bump` does not run `Drop` for values inside it. Store only types that need no drop, or use
  `bumpalo::boxed::Box`.

**Generational slab:** index plus generation, where the zero generation is never valid.
Metadata (generations, free state) lives **beside** the payload, never inside it.

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Handle { index: u16, generation: NonZeroU32 }

#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
pub enum SlabError {
    #[error("slab full")] Full,
    #[error("stale or foreign handle")] Stale,
}

#[derive(Debug)]
pub struct Slab<T, const N: usize> { slots: [Slot<T>; N] }
#[derive(Debug)]
struct Slot<T> { generation: NonZeroU32, value: Option<T> }

impl<T, const N: usize> Slab<T, N> {
    const VALID: () = assert!(N > 0 && N <= 1 << 16, "N must fit a u16 index");

    pub fn get(&self, h: Handle) -> Option<&T> {
        let slot = self.slots.get(usize::from(h.index))?;
        if slot.generation != h.generation {
            return None;                       // stale handle detected, not aliased
        }
        slot.value.as_ref()
    }

    pub fn remove(&mut self, h: Handle) -> Result<T, SlabError> {
        let slot = self.slots.get_mut(usize::from(h.index)).ok_or(SlabError::Stale)?;
        if slot.generation != h.generation {
            return Err(SlabError::Stale);
        }
        let value = slot.value.take().ok_or(SlabError::Stale)?;
        slot.generation = slot.generation.checked_add(1).unwrap_or(NonZeroU32::MIN);
        Ok(value)
    }
    // new() references Self::VALID; insert() returns Err(SlabError::Full) when no slot is free.
}
```

The `slab` crate is fine on the host, but it has **no generations**: a stale key silently
aliases a reused slot. Use `slotmap` or the pattern above when objects can die.

### 8.4 "Need memory?" is an event, not a hidden allocation

A component that might need more memory returns an event and leaves its state **unchanged**.
The caller supplies memory and calls again. Each request includes all padding, so one grant is
always enough.

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[must_use]
pub enum Step { Done(usize), NeedMemory { bytes: usize, align: usize } }

#[derive(Debug, Default)]
pub struct Decoder<'m> { window: Option<&'m mut [u8]> }

impl<'m> Decoder<'m> {
    pub const fn supply(&mut self, block: &'m mut [u8]) { self.window = Some(block); }

    pub fn run(&mut self, input: &[u8]) -> Step {
        let need = input.len();
        let Some(window) = self.window.as_deref_mut() else {
            return Step::NeedMemory { bytes: need, align: 1 };
        };
        let Some(dst) = window.get_mut(..need) else {
            return Step::NeedMemory { bytes: need, align: 1 };
        };
        dst.copy_from_slice(input);
        Step::Done(need)
    }
}
```

The same shape works for `Released { block }` (resumable teardown, one block per call) and
`Evicted { key, value }` (LRU caches).

### 8.5 Indices and handles over references

Reference entities by `u16`/`u32` indices into SoA arrays (§9.1), or by generational handles
for objects that can die. Indices survive relocation and serialization, need no lifetimes
between entities, and bound loops by the array length. Long-lived `&'a T` graphs between
entities, `Rc<RefCell<_>>` and intrusive linked lists are not allowed.

---

## 9. Data-Oriented and Data-Driven Design

### 9.1 Struct-of-arrays with fixed capacity

```rust
use heapless::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct SensorId(u8);

/// Hot fields in parallel arrays: one loop touches only the columns it needs.
#[derive(Debug, Default)]
pub struct Sensors<const N: usize> {
    value_mc: Vec<i32, N>,
    stamp_ms: Vec<u32, N>,
    valid: Vec<bool, N>,
}

impl<const N: usize> Sensors<N> {
    /// Linear scan over two hot columns; staleness by wrapping distance.
    pub fn stale(&self, now_ms: u32, max_age_ms: u32) -> impl Iterator<Item = SensorId> + '_ {
        self.stamp_ms.iter().zip(&self.valid).zip(0u8..)
            .filter(move |&((&t, &v), _)| !v || now_ms.wrapping_sub(t) > max_age_ms)
            .map(|(_, i)| SensorId(i))
    }
}
```

- Iterators with `zip` and `filter` replace indexed `for i in 0..n` loops. The bounds are
  proven, there is no `indexing_slicing`, and they vectorise as well as the indexed form.
- AoSoA chunks: `#[repr(C, align(32))] struct Chunk { x: [i32; 32], y: [i32; 32] }`, with
  `const _: () = assert!(size_of::<Chunk>() % 32 == 0);`.
- Hot per-tick fields go in internal-RAM statics. Cold data (names, history) goes in `static`
  tables (flash) or the bulk reservation.

### 9.2 Enum-indexed tables (data instead of `match` chains)

When states differ only in **data** (thresholds, durations, next state), put the data in a
table indexed by the enum. A crate-local macro declares the enum from its variant list, so
`COUNT` and `ALL` are **derived** rather than written by hand. A **sealed** `Dense` trait means
only that macro can make a table key. The one `as` and the one index sit in a typed wrapper,
and no raw `usize` ever reaches a table.

```rust
use core::{marker::PhantomData, ops::Index};

mod sealed { pub trait Sealed {} }

/// Sealed: implemented only by `dense_enum!`, so `index() < COUNT` holds by construction.
pub trait Dense: Copy + sealed::Sealed {
    const COUNT: usize;
    fn index(self) -> usize;
}

macro_rules! dense_enum {
    ($(#[$meta:meta])* $vis:vis enum $name:ident { $($variant:ident),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
        #[repr(u8)]
        $vis enum $name { $($variant),+ }

        impl $name {
            pub const ALL: [Self; [$($name::$variant),+].len()] = [$($name::$variant),+];
            pub const COUNT: usize = Self::ALL.len();

            #[expect(clippy::as_conversions, reason = "fieldless repr(u8) discriminant < COUNT")]
            #[must_use]
            pub const fn index(self) -> usize { self as usize }   // inherent + const: usable in const checks
        }

        impl sealed::Sealed for $name {}
        impl Dense for $name {
            const COUNT: usize = Self::COUNT;
            fn index(self) -> usize { Self::index(self) }
        }
    };
}

dense_enum!(pub enum State { Idle, Heating, Holding, Fault });
dense_enum!(pub enum Event { Start, Reached, Stop, SensorStale });

/// `[V; K::COUNT]` that only `K` can index.
#[derive(Debug, Clone, Copy)]
pub struct PerKey<K: Dense, V, const N: usize> { values: [V; N], _key: PhantomData<K> }

impl<K: Dense, V, const N: usize> PerKey<K, V, N> {
    const SIZED: () = assert!(N == K::COUNT, "table length must equal the key's variant count");

    pub const fn new(values: [V; N]) -> Self {
        let () = Self::SIZED;
        Self { values, _key: PhantomData }
    }

    /// Raw access for `const` invariant checks (trait `Index` is not const-callable).
    pub const fn values(&self) -> &[V; N] { &self.values }
}

impl<K: Dense, V, const N: usize> Index<K> for PerKey<K, V, N> {
    type Output = V;
    #[expect(clippy::indexing_slicing, reason = "k.index() < K::COUNT == N by construction")]
    fn index(&self, k: K) -> &V { &self.values[k.index()] }
}

use State as S;
type Row = PerKey<Event, State, { Event::COUNT }>;
const fn row(r: [State; Event::COUNT]) -> Row { PerKey::new(r) }

/// Rows = states, columns = events. Data, not control flow.
const NEXT_TABLE: PerKey<State, Row, { State::COUNT }> = PerKey::new([
    //   Start       Reached     Stop     SensorStale
    row([S::Heating, S::Idle,    S::Idle, S::Fault]), // Idle
    row([S::Heating, S::Holding, S::Idle, S::Fault]), // Heating
    row([S::Holding, S::Holding, S::Idle, S::Fault]), // Holding
    row([S::Fault,   S::Fault,   S::Idle, S::Fault]), // Fault
]);
static NEXT: PerKey<State, Row, { State::COUNT }> = NEXT_TABLE;   // one copy at run time

// Table invariant proven at build time: `Stop` leads to `Idle` from every state.
#[expect(clippy::indexing_slicing, reason = "const evaluation: out of bounds is a build error")]
const _: () = {
    let rows = NEXT_TABLE.values();
    let mut s = 0;
    while s < State::COUNT {
        assert!(matches!(rows[s].values()[Event::Stop.index()], S::Idle), "Stop must lead to Idle");
        s += 1;
    }
};

static DUTY_PERMILLE: PerKey<State, u16, { State::COUNT }> = PerKey::new([0, 1000, 350, 0]);

pub fn next(s: State, e: Event) -> State { NEXT[s][e] }
```

The build fails, with the message from the assertion, if a table has the wrong length, if
`Stop` doesn't lead to `Idle`, or if a variant is added without a table update. The macro
accepts no explicit discriminants, so discriminants are always `0..COUNT`.

When states differ in **behaviour**, keep exhaustive `match` (§3.7). A `match` on a fieldless
enum compiles to a jump table, and the compiler checks it is complete. One `static` table of
`fn` pointers indexed by state is the alternative when the actions must be data.

### 9.3 Model-driven generation

Author state machines, layouts and wire schemas as versioned TOML/JSON. Bake them into Rust
tables in `build.rs` (deterministic output, `include!(concat!(env!("OUT_DIR"), "/x.rs"))`) or
with a `--check` generator whose output is committed. Validate completeness and reachability
in the generator, and emit `const _: () = assert!(..)` for every invariant you derive.

---

## 10. Concurrency

- **Share nothing by default.** Ownership transfer (`move`) is the first tool. `Send`/`Sync` are
  type-level proofs, so never `unsafe impl Send` without a `// SAFETY:` explaining the exclusion.
- **No implicit global state.** State that belongs to the whole process or device (a signal
  handler's bookkeeping, a peripheral's claim bits) lives in a **control block** the user
  allocates and passes, by shared reference, to every instance that needs it: no hidden
  `static`, `OnceLock` or `thread_local!` inside a library. The block's fields are private
  interior-mutable types, and its constructor is a `const fn new()`, so the user chooses where
  it lives (a `static`, ideally, or the stack). Its documentation says that every instance must
  be given the **same** block: two blocks are two copies of state the system has only once, and
  instances that disagree about it behave erratically.
  - **The one exception** is a callback from the OS or hardware that receives no context
    argument (a Windows console handler, a C signal handler, an interrupt vector). It reaches
    the block through a single `static` pointer, set once from a `&'static` block: the call
    that installs the callback takes `&'static self`, and a second, different block is rejected.
    Name the callback and why it has no context next to the pointer.
- **Atomics come from `portable-atomic`**, not `core::sync::atomic`, so the user chooses the
  backend (native instructions where the target has them, `std`, or `critical-section` where
  it does not) through Cargo features. `default-features = false`; enable `std` or a fallback
  only in the binary. **Exception:** memory whose other party is not Rust code under this
  build (a ring shared with the kernel, memory shared with another process or a device) keeps
  `core::sync::atomic`, because a lock-based fallback is invisible to that party.
- **Interior mutability, in order of preference:**
  1. an atomic (above), for a value that fits in one word;
  2. a maintained lock-free structure: the `crossbeam` family (`crossbeam-queue`,
     `crossbeam-utils`) on the host, `heapless::spsc`/`heapless::mpmc` in `no_std`;
  3. a small hand-written lock-free structure on `portable-atomic`, model-checked with `loom`
     and run under Miri (below);
  4. a lock, only where none of these fits (state that must change together with a decision
     made under it). Prefer a **read-mostly** lock (`RwLock`, a seqlock) when readers
     outnumber writers, and never hold any lock across I/O.

  The `lockfree` crate is not allowed: unmaintained since 2018, with an unpatched soundness
  advisory (RUSTSEC-2026-0284: a double free and an uninitialized `Arc`, both reachable from
  safe code).
- **Collections with a bound known at compile time are `heapless`** (`heapless::Vec<T, N>`,
  `heapless::Deque`, `heapless::IndexMap`), also on the host and also for `collect`: the
  capacity is in the type, and the overflow is a `Result` at the push (§8.2).
- **`static mut` only in a run-once entry function.** A `static mut` declared inside a plain
  block in the entry function (`main`, a `#[entry]` function, a `#[test]` function body) has
  no other name in the program, and the entry function runs once, so the `&'static mut` the
  block returns is the only reference ever made to it. That is what makes it sound, so:
  - the block sits directly in the entry function, never in a helper, a library function or a
    loop, because a second call makes a second `&mut` to the same memory;
  - the entry function is never called again: deny `clippy::main_recursion` in binaries (it
    covers `main` only; no lint marks a function non-reentrant, so the rule is reviewed); in
    tests the harness calls each `#[test]` function once;
  - take the address with `&raw mut` (`&mut STATIC` is the denied `static_mut_refs`), each
    dereference in its own `unsafe` block with a `// SAFETY:` naming the run-once fact;
  - several statics go in one block returning a tuple for a destructuring `let`, or in
    several blocks.

  A library has no entry function, so in a library the pattern appears only in its tests,
  where it places large buffers in the binary's static memory instead of on the stack or the
  heap. For one-time initialisation outside an entry function in a binary, use `static` +
  an atomic, `OnceLock`, or `static_cell`; in a library, a field of the control block.
- **Name the ordering on every atomic access.** `Relaxed` for statistics counters,
  `Release`/`Acquire` pairs for publication, `SeqCst` only for Dekker-style pairs, with a comment
  naming the partner access.
- **Scoped threads** (`std::thread::scope`) and borrowing replace `Arc` on the host.
- **Approved lock-free set:** `heapless::spsc::Queue` (wait-free 1→1), the `crossbeam`
  queues, single-writer counters, multi-producer `fetch_or` dirty masks, seqlock/snapshot
  publication. Anything else must be model-checked with `loom` and run under Miri; `loom`
  replaces the atomic types, so hand-written structures take them through one `cfg(loom)`
  alias module.
- **Every wait has a timeout**, and a timeout is a `Result`. Never hold a lock across I/O or a
  display refresh.

- **Separate hot atomics by cache line.** Counters or indices written by different threads sit
  in their own `#[repr(align(64))]` wrapper (or `crossbeam_utils::CachePadded`); false sharing
  is a measured slowdown, not a correctness bug, so do it where profiling points.
- **Read-modify-write loops** use `try_update`/`update` (`1.95` on `core::sync::atomic`) or
  `fetch_update`/`compare_exchange_weak` (keep `fetch_update` when targeting `portable-atomic`),
  never a separate load and store. Use `AtomicPtr::{fetch_ptr_add, fetch_ptr_sub, fetch_byte_add,
  fetch_byte_sub}` (`1.91`) and `Atomic*::from_mut`/`from_mut_slice`/`get_mut_slice` (`1.98`)
  where applicable; downgrade an exclusive lock without dropping contention via
  `RwLockWriteGuard::downgrade` (`1.92`).
- **Futures follow the waker contract.** `poll` stores the waker from *every* call (skip the
  clone only when `will_wake` says it is the same), never blocks, and is cancellation-safe:
  dropping the future at any `.await` point leaves no half-done state behind. Wakers are
  called after every lock and `RefCell` borrow is released.

```rust
use heapless::spsc::{Consumer, Producer, Queue};
use portable_atomic::{AtomicU32, Ordering};

fn produce(mut tx: Producer<'_, u16>, dirty: &AtomicU32) {
    for v in 0..5u16 {
        while tx.enqueue(v).is_err() {
            core::hint::spin_loop();
        }
    }
    dirty.fetch_or(1 << 3, Ordering::Release); // pairs with the Acquire swap in the caller
}

fn consume(mut rx: Consumer<'_, u16>, count: usize) -> u32 { /* dequeue `count`, sum */ }

let mut q: Queue<u16, 8> = Queue::new();
let (tx, rx) = q.split();                     // borrows q: no 'static, no Arc
let dirty = AtomicU32::new(0);
let sum = std::thread::scope(|s| {
    s.spawn(|| produce(tx, &dirty));          // named fns keep nesting under the limit
    consume(rx, 5)
});
let changed = dirty.swap(0, Ordering::Acquire);
```

A control block, on the stack here, shared by two instances:

```rust
use core::marker::PhantomData;
use portable_atomic::{AtomicU32, Ordering};

/// State that belongs to the whole process, not to one instance. Give every instance the
/// same block: two blocks are two copies of state the system has only once, and instances
/// that disagree about it behave erratically.
#[derive(Debug)]
pub struct ProcessControlBlock {
    /// Bits only ever added: `fetch_or`, `load`.
    claimed: AtomicU32,
}

impl ProcessControlBlock {
    /// An empty block, usable in a `static` or on the stack.
    pub const fn new() -> Self {
        Self { claimed: AtomicU32::new(0) }
    }
}

#[derive(Debug)]
pub struct Driver<'pcb> {
    pcb: &'pcb ProcessControlBlock,
    _not_send: PhantomData<*const ()>,
}

impl<'pcb> Driver<'pcb> {
    pub const fn new(pcb: &'pcb ProcessControlBlock) -> Self {
        Self { pcb, _not_send: PhantomData }
    }

    /// `Release`: pairs with the `Acquire` in `claimed`.
    pub fn claim(&self, bit: u32) {
        self.pcb.claimed.fetch_or(1 << (bit & 31), Ordering::Release);
    }

    pub fn claimed(&self) -> u32 {
        self.pcb.claimed.load(Ordering::Acquire)
    }
}

let pcb = ProcessControlBlock::new();
let (a, b) = (Driver::new(&pcb), Driver::new(&pcb));
a.claim(3);
assert_eq!(b.claimed(), 1 << 3);
```

Mutable statics in a run-once entry function, two of them destructured from one block:

```rust
fn main() {
    let (rx, tx): (&'static mut [u8; 64], &'static mut heapless::Vec<u8, 64>) = {
        static mut RX: [u8; 64] = [0; 64];
        static mut TX: heapless::Vec<u8, 64> = heapless::Vec::new();
        let (rx, tx) = (&raw mut RX, &raw mut TX);
        // SAFETY: `main` runs once (`clippy::main_recursion` is denied) and `RX` is named
        // only in this block, so this is the only reference to it ever made.
        let rx = unsafe { &mut *rx };
        // SAFETY: as for `RX`.
        let tx = unsafe { &mut *tx };
        (rx, tx)
    };
    rx[0] = 1;
    tx.push(rx[0]).ok();
}
```

---

## 11. Wire Formats, Bit Fields and Flags

A C codebase can only describe the gaps here with conventions and generated code. Rust closes
most of them:

| C gap | Rust mechanism |
|---|---|
| No enforced borrow of the receive buffer | `Packet<'a>` borrows `&'a [u8]`. The compiler stops the buffer being reused while views exist |
| Public aggregates can be forged | Private fields + a fallible `parse`, so holding a `Packet` proves validation ran |
| No compile-time "required field omitted" check | Typestate builder; `bitbybit`'s `builder()` won't `build()` until every field is set |
| Overlaying structs on bytes is UB | `zerocopy` derives prove layout, alignment and validity of every bit pattern, so `ref_from_prefix` is safe |
| `uint16_t` aliases don't carry endianness | `zerocopy::byteorder::big_endian::U16` is a distinct type with alignment 1 |
| Bitfield order is implementation-defined | `bitbybit` fields with explicit LSB0 ranges and width-checked `arbitrary-int` types (`u4`, `u12`) |
| Enum membership must be checked by hand | `#[bitenum(.., exhaustive = false)]` fields return `Result<Enum, uN>`; `bitflags::from_bits` returns `None` on unknown bits |
| Field width overflow is truncated silently | `u4::try_new(x)` returns `Result`. `u4::new(x)` panics when out of range, so use it only in `const` items, where the panic becomes a build error |

### 11.1 Four separate checks: keep them apart

1. **Memory:** the slice is long enough for the header. Use `zerocopy::*::ref_from_prefix` or
   `split_first_chunk`.
2. **Representation:** the bytes form valid values. zerocopy proves this for integers and byte
   arrays only. Enums, flags and booleans decode through `bitbybit`, `bitflags` or `TryFrom`.
3. **Protocol:** version, ranges, reserved bits, length relationships and counts.
4. **Integrity and authenticity:** CRC or MAC over the **original** bytes, before the message is
   published. A CRC is not authentication.

`zerocopy::FromBytes` says only that "every bit pattern is a valid *Rust value*". It knows
nothing about versions, lengths or checksums. `bitbybit`'s LSB0 numbering describes **the
decoded integer**; it is not a transmission bit order. Specify byte order per field, bit
numbering, and stream bit order separately.

### 11.2 Layout with zerocopy

```rust
use zerocopy::byteorder::big_endian::{U16, U32};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

/// Byte-for-byte wire image: alignment 1, explicit byte order, no padding.
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub struct RawHeader {
    pub magic: [u8; 2],
    pub ver_kind: u8,          // decoded by bitbybit: VerKind
    pub flags: u8,             // decoded by bitflags: Flags (unknown bits rejected)
    pub len: U16,
    pub seq: U32,
    pub crc: U16,
    pub reserved: [u8; 2],     // policy: transmit 0, ignore on receive
}
const _: () = assert!(size_of::<RawHeader>() == 14);
const _: () = assert!(align_of::<RawHeader>() == 1);
const _: () = assert!(core::mem::offset_of!(RawHeader, len) == 4);
```

- `IntoBytes` refuses to derive if the type has padding, so padding cannot leak onto the wire.
- `Unaligned` refuses to derive unless the alignment is 1, so no aligned load of a wire field
  is possible.
- Don't use `#[repr(packed)]` on wire types. Taking a reference to a field is an error, and the
  byte-order wrappers already give alignment 1.
- Don't use `transmute`, `bytemuck::cast` without derives, or union punning.

### 11.3 Sub-byte fields with bitbybit and flag sets with bitflags

```rust
/// `bitbybit` generates accessors without `#[must_use]`; relax that pedantic lint here only.
mod fields {
    #![allow(clippy::must_use_candidate, reason = "bitbybit-generated accessors")]

    use arbitrary_int::{u4, u12};
    use bitbybit::{bitenum, bitfield};

    #[bitenum(u4, exhaustive = false)]
    #[derive(Debug, PartialEq, Eq)]
    pub enum Kind { Data = 1, Ack = 2, Ping = 3 }

    /// LSB0 positions within the decoded u8.
    #[bitfield(u8, default = 0)]
    #[derive(Debug, PartialEq, Eq)]
    pub struct VerKind {
        #[bits(4..=7, rw)] version: u4,
        #[bits(0..=3, rw)] kind: Option<Kind>,   // getter returns Result<Kind, u4>
    }

    /// A 16-bit register: field width enforced by the type.
    #[bitfield(u16, default = 0)]
    #[derive(Debug)]
    pub struct AdcSample {
        #[bits(4..=15, r)] value: u12,
        #[bit(0, r)] overrun: bool,
    }
}
pub use fields::{AdcSample, Kind, VerKind};

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    #[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
    pub struct Flags: u8 {
        const ACK_REQ  = 1 << 0;
        const FRAGMENT = 1 << 1;
        const LAST     = 1 << 2;
    }
}

// Encoding: `builder()` will not `build()` until every field is set.
const V1: u4 = u4::new(1);   // in a const item, an out-of-range literal is a build error
let raw: u8 = VerKind::builder().with_version(V1).with_kind(Kind::Ack).build().raw_value();
```

`bitflags` constructors and what they're for:

| Constructor | On unknown bits | Use for |
|---|---|---|
| `from_bits(b)` | `None` | **received data** (the default) |
| `from_bits_truncate(b)` | drops them | protocols that say "ignore reserved bits" |
| `from_bits_retain(b)` | keeps them | pass-through/forwarding that must preserve them |

`bitbybit` `rw`/`r`/`w` access modes become the API: a read-only status register has no
setter. A field range that doesn't match the field type's width is a compile error.

### 11.4 Validated view with private fields

```rust
#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WireError {
    #[error("buffer shorter than a header")] Truncated,
    #[error("bad magic")] Magic,
    #[error("unsupported version {0}")] Version(u8),
    #[error("unknown kind {0}")] Kind(u8),
    #[error("unknown flag bits {0:#04x}")] Flags(u8),
    #[error("declared length {declared} exceeds available {available}")]
    Length { declared: usize, available: usize },
}

/// Only `parse` builds one: holding a `Packet` proves every check passed.
#[derive(Debug, Clone, Copy)]
pub struct Packet<'a> { header: &'a RawHeader, kind: Kind, flags: Flags, payload: &'a [u8] }

impl<'a> Packet<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, WireError> {
        // Fixed-width fields can also be sliced via `split_first_chunk` / `as_array::<N>()` (`1.93`),
        // and single-byte protocol flags checked via `bool::try_from(u8)` (`1.95`).
        let Ok((header, rest)) = RawHeader::ref_from_prefix(bytes) else {
            return Err(WireError::Truncated);                             // memory
        };
        if header.magic != *b"KM" {
            return Err(WireError::Magic);                                 // protocol
        }
        let vk = VerKind::new_with_raw_value(header.ver_kind);
        if vk.version().value() != 1 {
            return Err(WireError::Version(vk.version().value()));
        }
        let kind = vk.kind().map_err(|raw| WireError::Kind(raw.value()))?;   // representation
        let flags = Flags::from_bits(header.flags).ok_or(WireError::Flags(header.flags))?;
        let declared = usize::from(header.len.get());
        let Some(payload) = rest.get(..declared) else {
            return Err(WireError::Length { declared, available: rest.len() });
        };
        // integrity: verify header.crc over the original bytes here, before returning
        Ok(Self { header, kind, flags, payload })
    }

    pub const fn kind(&self) -> Kind { self.kind }
    pub const fn payload(&self) -> &'a [u8] { self.payload }
    pub const fn seq(&self) -> u32 { self.header.seq.get() }
}
```

The encoder writes **every** byte, reserved ones included (`header.write_to(head)` +
`copy_from_slice`). It checks `payload.len()` against the length field with `u16::try_from`,
and computes the total with `checked_add`.

### 11.5 Framing and stuffing

Keep fixed-field packing, length-changing codecs (COBS, HDLC bit stuffing) and line coding
(NRZI, Manchester) as three separate layers. Streaming codecs are state machines over
caller-owned buffers. They return `enum Progress { Done { consumed, produced }, NeedInput,
NeedOutput, Invalid(E) }` with exact counts, and on backpressure they never lose or duplicate
a bit.

---

## 12. Unsafe Code and Hardware/OS Boundaries

### 12.1 Rules

- `unsafe_code = "deny"` crate-wide. Each boundary module opts in with
  `#![allow(unsafe_code, reason = "...")]`. Keep that list short and review it as a whole.
- Every `unsafe {}` block has one operation and a `// SAFETY:` comment above it
  (`undocumented_unsafe_blocks`, `multiple_unsafe_ops_per_block`).
- Every `unsafe fn` and `unsafe trait` documents `# Safety`. Inside an `unsafe fn`, each
  operation still needs its own block (`unsafe_op_in_unsafe_fn`).
- **Contain it:** one `unsafe` constructor states the contract, and every method built on it is
  safe. Expose `&self`/`&mut self` APIs so the borrow checker enforces exclusivity from then on.
- Type tricks reduce unsafe instead of adding to it. Before writing `unsafe`, try
  `#[repr(transparent)]` newtypes, `MaybeUninit` through `core::array::from_fn` / `[const { .. }; N]`,
  niches (`NonZero`, `NonNull`, `Option<&T>`), ZST tokens and invariant brands.
- Run every crate with `unsafe` under **Miri** (`cargo +nightly miri test`) in CI. Use host
  fakes for MMIO addresses.
- **Unwind safety.** Unless the profile aborts on panic, unsafe code must leave every invariant
  valid at every point where a panic can unwind: a user callback, an overflow check, an
  allocation, an `Index`. Commit state changes after the last call that can panic, or restore
  them in **`core::mem::DropGuard`** (`1.100`, `const fn new` / `dismiss`) instead of rolling a
  custom guard struct or pulling in `scopeguard`. A panic may leak; it must never leave a
  dangling pointer or a double-free behind.
- **`MaybeUninit`, `NonNull`, and `UnsafeCell` helpers:** prefer `[MaybeUninit<T>]::{write_copy_of_slice,
  write_clone_of_slice, assume_init_ref, assume_init_mut, assume_init_drop}` (`1.93`, `const`)
  and `[MaybeUninit<T; N>]`/`Cell` array `From`/`AsRef`/`AsMut` conversions (`1.95`) over raw
  pointer casts; use `NonNull::{from_ref, from_mut, without_provenance, with_exposed_provenance,
  expose_provenance}` (`1.89`, `const`) to preserve provenance; and use `UnsafeCell::{as_ref_unchecked,
  as_mut_unchecked, replace}` (`1.100`, `const`) inside `unsafe` boundary modules instead of ad-hoc
  `&*cell.get()`.
- **Drop order is part of soundness.** Struct fields drop in declaration order, locals in reverse
  order. Where one field must outlive another (a kernel ring before the memory it points into),
  write the order down next to the fields or enforce it in an explicit `Drop` with
  `ManuallyDrop` fields. Do not rely on a reader noticing the declaration order.
- **`ManuallyDrop` instead of `mem::forget`** (which the lints deny) when ownership is handed
  elsewhere: it is visible in the type and cannot be forgotten halfway through a function.
- **Validity versus safety invariants.** A value must always be *valid* (no uninitialised
  `bool`, no null `&T`, no out-of-range enum); a *safety* invariant (`String` is UTF-8, a
  length fits a buffer) may be broken temporarily inside a private module, but never across
  a safe public function. Name which kind a `// SAFETY:` comment relies on.
- **Audit `Send` and `Sync` as API.** Auto traits leak through every field, so adding a raw
  pointer or `Rc` silently removes them and adding an `Arc<Mutex<_>>` silently grants them.
  Lock the intended set with a `const` assertion (§18.4); opt out on purpose with a
  `PhantomData<*const ()>` field.

### 12.2 Example: typed MMIO register + singleton token

```rust
#![allow(unsafe_code, reason = "MMIO boundary; every block carries a SAFETY comment")]
use core::{marker::PhantomData, ptr::NonNull, sync::atomic::{AtomicBool, Ordering}};

mod sealed { pub trait Sealed {} }
pub trait Access: sealed::Sealed {}
pub trait Readable: Access {}
pub trait Writable: Access {}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum R {}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum W {}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum RW {}
// impl Sealed + Access for R, W, RW; Readable for R, RW; Writable for W, RW.

/// Not Clone: one owner per register.
#[derive(Debug)]
pub struct Reg<T: Copy, A: Access> { ptr: NonNull<T>, _mode: PhantomData<A> }

impl<T: Copy, A: Access> Reg<T, A> {
    /// # Safety
    /// `ptr` is a valid, aligned MMIO address for `T` for `'static`,
    /// and no other `Reg` for that address exists.
    pub const unsafe fn new(ptr: NonNull<T>) -> Self { Self { ptr, _mode: PhantomData } }
}

impl<T: Copy, A: Readable> Reg<T, A> {
    pub fn read(&self) -> T {
        // SAFETY: `new`'s contract: valid, aligned, exclusively owned address.
        unsafe { self.ptr.read_volatile() }
    }
}

impl<T: Copy, A: Writable> Reg<T, A> {
    pub fn write(&mut self, value: T) {
        // SAFETY: as in `read`; `&mut self` makes this the only writer.
        unsafe { self.ptr.write_volatile(value) }
    }
}

/// Zero-sized capability: obtainable once.
#[derive(Debug)]
#[expect(missing_copy_implementations, reason = "capability token: a copy would duplicate exclusive access")]
pub struct Uart0 { _private: () }
static UART0_TAKEN: AtomicBool = AtomicBool::new(false);
impl Uart0 {
    pub fn take() -> Option<Self> {
        if UART0_TAKEN.swap(true, Ordering::AcqRel) {
            return None;
        }
        Some(Self { _private: () })
    }
}
```

`Reg<u32, R>::write` does not exist, which is the sealed-subset pattern from §3.2 applied to
access modes. For real chips, prefer the vendor PAC/HAL (generated with `svd2rust` or
`chiptool`). Write your own `Reg` only for what the HAL leaves out.

### 12.3 FFI

`extern "C"` declarations go in one `sys` module. Wrap each one in a safe function that turns
return codes into `Result<_, PlatformError>` (a `thiserror` enum with an `#[error("..")] Raw(i32)`
fallback), converts pointer/length pairs to slices, and ties lifetimes to the borrowed
arguments. Use `#[repr(C)]` types only on that boundary, and `bindgen` output only inside `sys`.
A panic must not unwind across an `extern "C"` boundary (it aborts since Rust 1.81); callbacks
handed to C either catch it with `std::panic::catch_unwind` or are declared `extern "C-unwind"`
on both sides. When an interface requires defining a C-variadic function or non-standard ABI,
use stabilized `extern "C"`/`"C-unwind"` variadics (`...` with `VaList`, `1.99`) or
`extern "custom"` (`1.100`).

### 12.4 Inline assembly and SIMD

- Write portable Rust first and check whether LLVM already vectorises it (`cargo asm` or
  `objdump -d` in release). Use `core::arch` intrinsics before `asm!`, and `asm!` only for
  instructions that no intrinsic exposes (vendor SIMD extensions, for example).
- One `asm!` block holds the whole kernel: loads, arithmetic, stores and the loop. Use named
  operands, per-statement `#[cfg(...)]` (`1.93`) where an instruction differs slightly,
  128-bit vector-register operands on x86 (`1.99`), `out(<class>) _` for scratch registers,
  `inout` for cursors, and `options(nostack, preserves_flags, pure, nomem, readonly)` wherever
  true. Register state never carries over between two `asm!` blocks.
- Each kernel has a safe wrapper and an **identical-signature portable fallback** behind
  `#[cfg]`. A test compares the two on the host.
- Alignment and lane-multiple requirements go in the **type** (`#[repr(align(16))]` wrapper,
  `[T; 16]` chunks) rather than being asserted at run time.
- Miri cannot execute inline assembly, so select the fallback under `cfg(miri)` as well.
- Kernels that can only be assembled on the host count as "assembled, not executed" until a
  device self-test has run them.

```rust
/// Safe API; asm on x86_64, portable elsewhere (and under Miri).
#[must_use]
pub fn add_sat_u8x16(a: [u8; 16], b: [u8; 16]) -> [u8; 16] { imp::add_sat_u8x16(a, b) }

#[cfg(all(target_arch = "x86_64", not(miri)))]
mod imp {
    #![allow(unsafe_code, reason = "SIMD kernel; one asm block with a SAFETY comment")]
    use core::arch::asm;

    pub(super) fn add_sat_u8x16(a: [u8; 16], b: [u8; 16]) -> [u8; 16] {
        let mut out = a;
        // SAFETY: SSE2 is baseline on x86_64; both pointers address 16 bytes owned by this
        // frame; movdqu tolerates any alignment; no stack or flags use.
        unsafe {
            asm!(
                "movdqu {t0}, [{dst}]",
                "movdqu {t1}, [{src}]",
                "paddusb {t0}, {t1}",
                "movdqu [{dst}], {t0}",
                dst = in(reg) out.as_mut_ptr(),
                src = in(reg) b.as_ptr(),
                t0 = out(xmm_reg) _,
                t1 = out(xmm_reg) _,
                options(nostack, preserves_flags),
            );
        }
        out
    }
}

#[cfg(any(not(target_arch = "x86_64"), miri))]
mod imp {
    pub(super) fn add_sat_u8x16(a: [u8; 16], b: [u8; 16]) -> [u8; 16] {
        core::array::from_fn(|i| a.get(i).zip(b.get(i)).map_or(0, |(x, y)| x.saturating_add(*y)))
    }
}
```

---

## 13. Dependency Policy

Use `core`, then `alloc`, then `std`, then a crate. Add a crate only if it **closes a gap in
the language** or **improves ergonomics significantly**, and say which in a comment in
`Cargo.toml`.

| Crate | Gap it closes | Notes |
|---|---|---|
| `thiserror` | Boilerplate `Display`/`Error`/`From` for error enums | `default-features = false` for `no_std` |
| `zerocopy` | Safe byte ↔ struct views with layout proofs | derive feature; prefer over `bytemuck` for wire data |
| `bitbybit` + `arbitrary-int` | No native bit fields or `uN` types | compile-time width checks, typestate builder |
| `bitflags` | No native flag-set types | `from_bits` for untrusted input |
| `heapless` | Fixed-capacity collections and wait-free SPSC in `no_std` | capacity in the type |
| `bumpalo` | Arena allocation with explicit lifetime | `collections` feature for `Vec`/`String` in an arena |
| `fixed` | No native fixed-point types | `I16F16` etc.: `const` literals, checked/saturating/wrapping ops, `bytemuck`; `serde`/`defmt`/`num-traits` as features (§17.1) |
| `ultraviolet` (needs `std`) | No SIMD-friendly geometric algebra in `core` | `Vec3`, `Rotor3`, `Isometry3`, `Similarity3`, wide `*x4`/`*x8` SoA types; `f32`/`f64` only (§17.2) |
| `serde`, `defmt` (optional features) | Serialization, compact logging on targets | derived behind `cfg_attr(feature = ..)` (§18.2) |
| `mint` (optional feature) | Interop types between math crates | lets `ultraviolet` values cross into `glam`/`nalgebra` APIs |
| `subtle` | No language guarantee of constant-time code | `ConstantTimeEq`, `Choice`, `CtOption` for secret-dependent logic |
| `portable-atomic` | Atomics whose backend the user picks (native, `std`, `critical-section`) | every atomic except memory shared with a party outside the build (§10) |
| `critical-section` | Portable interrupt-safe sections on targets without CAS | |
| `crossbeam-queue`, `crossbeam-utils` (host) | Maintained lock-free queues, `CachePadded`, scoped helpers | preferred interior mutability after atomics (§10); not `lockfree` |
| `slotmap` (host) | Generational handles with growth | prefer a fixed slab on targets |
| `rayon` (host) | Data-parallel thread pool | never in libraries meant for `no_std` |
| `proptest`, `trybuild`, `loom` (dev) | Property tests, compile-fail fixtures, interleaving model checks | dev-dependencies only |

The following are **not allowed** in libraries: `anyhow`/`eyre` (they erase error types),
`lazy_static`/`once_cell` (use `std::sync::OnceLock`/`LazyLock` or `const`), `cfg-if` (use
`core::cfg_select!`, `1.95`), `scopeguard` (use `core::mem::DropGuard`, `1.100`), `itoa` (use
`core::fmt::NumBuffer` + `format_into`, `1.98`), `num-traits` for one function, and any crate
pulled in just for a macro you could write in ten lines.

Set `default-features = false` everywhere and enable features one at a time. Run `cargo deny`
(licenses, advisories, duplicates) and `cargo udeps` or `cargo machete` in CI.

- **Add dependencies with `cargo add`** (`cargo add name --no-default-features -F feat`), not
  by typing into `Cargo.toml`: it resolves a current version and checks feature names. Then
  add the "gap it closes" comment by hand.
- **Features are additive.** Enabling a feature may add items and implementations; it must
  never remove or change one, because Cargo unifies features across the whole build graph.
  No `cfg(not(feature = ..))` that changes a public signature, and no mutually exclusive
  features. Optional backends are features that add a variant's driver, not ones that swap
  behaviour.
- **Check the feature matrix.** `cargo hack check --each-feature` (or `--feature-powerset`
  when features interact) proves every combination builds.
- **MSRV is part of the contract.** Declare `rust-version` in `Cargo.toml`, test it in CI, and
  raise it in a minor release only with a changelog line.

---

## 14. Naming, API Shape and Documentation

- Follow the Rust API Guidelines: `as_` (cheap borrow), `to_` (expensive or owned), `into_`
  (consuming), `try_` (fallible), `checked_`/`wrapping_`/`saturating_` (arithmetic policy),
  `_mut`, `iter`/`iter_mut`/`into_iter`.
- A suffix means the same contract everywhere: `*_bound` is a worst-case size, `*_in` takes an
  allocator or arena, `try_*` returns `Result`/`Option`.
- Prefer generics and generic `const N` over `dyn` and runtime sizes. Use `dyn` only where code
  size has been measured and matters more. Use `impl Trait` for an argument callers never need
  to name; use a named `<T>` when the type appears more than once or a caller may need the
  turbofish (`impl Trait` arguments forbid it).
- **Thin generic shell, non-generic core.** A public function generic over a conversion
  (`impl AsRef<Path>`, `impl Into<Vec<u8>>`) converts and immediately calls a private
  non-generic function, so only the shell is monomorphised per caller type.
- **Accept the most general borrow** (`&[T]` over `&Vec<T>`, `&str` over `&String`,
  `AsRef`/`Borrow` where callers hold several forms); **return the most specific owned type**.
- **Keep traits object-safe** unless there is a reason not to: put generic or `Self`-returning
  methods behind `where Self: Sized` so `dyn Trait` stays possible.
- **Seal traits that downstream code must not implement** (§3.2), so adding a method later is
  not a breaking change.
- **`Deref` only for smart pointers.** A newtype exposes what it wants with methods or
  `AsRef`; it does not inherit its inner type's whole API through `Deref`.
- **Error types** implement `std::error::Error` (or `core::error::Error`) and `Display`, are
  `Send + Sync + 'static`, and keep `source()` chains intact. A library never returns
  `Box<dyn Error>` from a public function.
- **Doc lints:** keep `rustdoc::broken_intra_doc_links` and `rustdoc::private_intra_doc_links`
  at zero (`cargo doc --no-deps`), link items with intra-doc links, and hide examples' setup
  with `# ` lines rather than leaving the example uncompiled.
- **Declarative macros** refer to crate items through `$crate::`, document every arm, and stay
  `macro_rules!` until a proc macro clearly pays for its build time.
- Prefer `From`/`TryFrom` impls over ad-hoc `from_x` functions, and don't use `as`.
- Mark everything `#[must_use]` if ignoring it is a bug (builders, pure getters, `Step` events).
- Keep items `pub(crate)` unless they're part of the public API (`unreachable_pub`).
- Docs: `# Errors`, `# Panics` (should be empty, since the lint denies undocumented panics),
  `# Safety`, and an example. Doctests are tests (§15).

---

### 14.1 Semver hygiene

A public item is a promise. These changes are **breaking** even though they look additive:

- adding a public field to a struct whose fields are all public, or a variant to an enum
  that is not `#[non_exhaustive]`;
- adding a trait method without a default to an unsealed trait, or a blanket `impl`;
- removing an auto trait (`Send`, `Sync`, `Unpin`) by changing a private field;
- removing `Copy`, `Clone`, `Default` or any other derive;
- adding a generic parameter without a default, or tightening a bound.

Use `#[non_exhaustive]` on public enums and structs that are expected to grow (errors, kinds,
configuration), and leave it off types whose shape is the point (a typestate tag, a two-variant
choice). Run `cargo semver-checks` before every release of a published crate.

---

## 15. Verification

| Check | Command / tool | Catches |
|---|---|---|
| Lints | `cargo clippy --all-targets --all-features -- -D warnings` (also catches generic const asserts; `cargo check` does not) | the §2 baseline |
| Format | `cargo fmt --check` | |
| Unit + doctests | `cargo test --all-features` | behaviour; doc examples stay correct |
| **Compile-fail proofs** | ```` ```compile_fail ```` doctests (error code not enforced on stable) or `trybuild` (checks the exact diagnostic) | a typestate, seal, brand or const assertion that silently stopped rejecting |
| Property tests | `proptest` against a naive reference model | edge cases; encoder/decoder round trips **plus** an independent decoder |
| Mutation testing | `cargo mutants` | tests that pass whatever the code does (the "negative control" rule: every new test must kill at least one mutant) |
| UB | `cargo +nightly miri test` (asm paths switch to the fallback under `cfg(miri)`) | unsafe code, aliasing, uninitialised reads |
| Concurrency | `loom` model tests; `-Zsanitizer=thread` on nightly | lost wake-ups, ordering bugs |
| Fuzzing | `cargo fuzz` on every `parse`/`decode` | hostile input |
| Both profiles | `cargo test` **and** `cargo test --release` | optimiser-dependent and overflow-check differences |
| No allocation | `disallowed_types` + (target) link with no global allocator / `nm` for `__rust_alloc` | hidden heap use |
| Targets | `cargo build --target <each>` in dev and release | target-specific `cfg` and width bugs |
| Supply chain | `cargo deny check`, `cargo machete` | licenses, advisories, unused dependencies |
| Feature matrix | `cargo hack check --each-feature` | features that only build together, non-additive features (§13) |
| API compatibility | `cargo semver-checks` | accidental breaking changes (§14.1) |
| Benchmarks | `criterion` (or `divan`) with `core::hint::black_box` on inputs and outputs | a "speed-up" the optimiser invented; compare several runs, not one |

Test across: empty/full/one-element, `MAX`/wraparound, every truncation of a wire input, every
split point of a streaming input, invalid enum/flag values, stale handles, and exhaustion.
Assert that **state is unchanged** after every failure.

In tests, prefer `core::assert_matches!` (`1.96`) for pattern checks with bindings or guards.
Unit tests live in a `#[cfg(test)] mod tests` beside the code and may reach private items;
integration tests in `tests/` see only the public API and are the first user of it. Test-only
helpers on production types are `#[cfg(test)]`, never `pub` with a "do not use" comment.

---

## 16. Numerics, Measurements, Control and Secrets

### 16.1 Bit manipulation

Use the inherent integer and `NonZero` methods (`const fn`, no UB, compile to single
instructions): `count_ones`, `leading_zeros`, `trailing_zeros`, `checked_ilog2`,
`is_power_of_two`, `checked_next_power_of_two`, `rotate_left`, `swap_bytes`, `reverse_bits`,
`to_be_bytes`/`from_le_bytes`, `checked_shl`/`checked_shr` (`None` when the shift count reaches
the type's width), and the stabilized Rust `1.97` bit-scan/isolation methods: **`lowest_one`**,
**`highest_one`**, **`isolate_lowest_one`**, **`isolate_highest_one`**, and **`bit_width`**.
Never write inline bit-hacks (`x & (x - 1)`, `x & x.wrapping_neg()`, `T::BITS - x.leading_zeros()`)
or unchecked shift subtraction (`1 << bit_idx` where `bit_idx` might equal width) in system code.
For multi-word arithmetic use `carrying_add`, `borrowing_sub`, `carrying_mul`, and
`carrying_mul_add` (`1.91`). Put any multi-step trick (bit-interleave, Hilbert index, parity-spread)
behind a named `const fn` with a doc comment and a test against a bit-at-a-time reference.

### 16.2 Fixed-point

See §17.1: use the `fixed` crate wrapped in domain newtypes. Don't write your own Q-format
arithmetic.

### 16.3 Measurements

- A reading carries its validity and timestamp: `struct Reading { value: MilliCelsius, at:
  Millis }` inside `enum Sample { Valid(Reading), Stale { last: Reading }, Missing }`. Stale or
  NaN data never becomes `0`, and the display shows "—" instead.
- Document the unit (in the type), range, sample rate, timestamp source, filter delay and
  maximum age next to the type.
- Filters and decimators keep their state in fixed rings (`heapless::Deque`, `Ring<T, N>`).
  State resets after a gap, and the reset is tested.
- Publish to display or consumer tasks as a snapshot (latest value, copied out). Never hand out a
  reference into the filter state.

### 16.4 Control loops

Use feedback only when an actuator is being regulated. Start with hysteresis or a P
controller. The loop period, jitter budget and stale-sample behaviour are constants with
`const` assertions. Mode (`Disabled`/`Active`/`Fault`) is an enum-indexed table (§9.2).
Outputs pass through `Saturating`/`clamp` with rate limits. The integrator has anti-windup.
A safety interlock independent of the controller can force the output off. No display or
blocking I/O runs inside the loop. Validate in a host simulation test before running on hardware.

### 16.5 Bounded dynamic programming

Use DP only when optimal substructure and overlapping subproblems beat a greedy or sorting
solution within the budget. Work bottom-up in `[[Cost; W]; H]` arrays sized by const generics
(with `const` assertions on the dimensions). No recursion. Costs are fixed-width, use
`checked_add`, and `Cost::MAX` is an explicit "unreachable" sentinel. Tables that don't depend
on the input are baked by `build.rs`. Verify against exhaustive enumeration on small inputs
in a test.

### 16.6 Secrets

Code that touches secrets uses `subtle` (`ConstantTimeEq`, `ConditionallySelectable`): no
`==` on MACs or keys, and no early-return comparison loops. Branches and indexing never
depend on secret values. Secret buffers are newtypes that zero themselves on `Drop` (the
`zeroize` crate) and implement neither `Debug` nor `Display`. Use audited crates (RustCrypto,
`ring`, platform TLS) rather than your own primitives. Where you must write your own, check the
object code for secret-dependent branches in every release profile.

---

## 17. Numeric Types: `fixed` and `ultraviolet`

The two crates cover the two numeric worlds of the C codebase (`fixed.h` + `linalg_q16.h`
versus `linalg_real.h`). Keep them apart, and convert at **one** boundary:

| | `fixed` (Q16.16, Q8.8, ...) | `ultraviolet` (`f32`, `f64`, SIMD) |
|---|---|---|
| Determinism | bit-identical on every target and opt level | follows the FPU; SIMD and FMA can change rounding |
| Where | ISRs, unpinned tasks, control loops, stored or transmitted values, anything with reference vectors | host tools, rendering, pinned FPU tasks, simulations, reference models |
| `no_std` | yes (`std` only for `serde-str`) | **no**: 0.10 has no `#![no_std]`. Put it behind a feature (`float = ["dep:ultraviolet"]`) |
| Overflow | explicit `checked_*`/`saturating_*`/`wrapping_*`; operators panic | none (`inf`/`NaN`); classify before converting back |
| Layout vocabulary | your own newtypes (`Vec3Q`) | `Vec3`, `Bivec3`, `Rotor3`, `Mat3/4`, `Isometry3`, `Similarity3`; `*x4`/`*x8` SoA wide types; `D*` for `f64` |

### 17.1 `fixed`: the deterministic core

```rust
use fixed::types::{I16F16, U16F16};

pub type Q16 = I16F16;    // signed Q16.16
pub type UQ16 = U16F16;   // unsigned Q16.16

pub const HALF: Q16 = Q16::lit("0.5");          // exact decimal literal, parsed at compile time
pub const MAX_TEMP: Q16 = Q16::lit("300");
const _: () = assert!(MAX_TEMP.to_bits() == 300 << 16, "literal is exact");
// const TOO_BIG: Q16 = Q16::lit("40000");      // build error (E0080): out of range

/// Domain newtype over `fixed`: derives the full value trait set (§18).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Vec3Q { pub x: Q16, pub y: Q16, pub z: Q16 }

impl Vec3Q {
    pub const ZERO: Self = Self { x: Q16::ZERO, y: Q16::ZERO, z: Q16::ZERO };

    /// `None` on overflow. No operator overloads: the policy is in the name.
    pub fn checked_add(self, o: Self) -> Option<Self> {
        Some(Self {
            x: self.x.checked_add(o.x)?,
            y: self.y.checked_add(o.y)?,
            z: self.z.checked_add(o.z)?,
        })
    }

    pub const fn saturating_add(self, o: Self) -> Self {
        Self {
            x: self.x.saturating_add(o.x),
            y: self.y.saturating_add(o.y),
            z: self.z.saturating_add(o.z),
        }
    }

    pub fn checked_dot(self, o: Self) -> Option<Q16> {
        let (xx, yy, zz) = (self.x.checked_mul(o.x)?, self.y.checked_mul(o.y)?, self.z.checked_mul(o.z)?);
        xx.checked_add(yy)?.checked_add(zz)
    }
}
```

Rules:

- **Aliases for formats, newtypes for meaning.** `type Q16 = I16F16` names the format, as
  `fixed_q16.h` did. `MilliCelsius(Q16)` and `Vec3Q` carry the meaning and the invariants.
  Never expose `.to_bits()` arithmetic. `from_bits`/`to_bits` are for wire images and logs only.
- **No `+ - * /` on `fixed` values.** The operators panic on overflow while
  `overflow-checks` is on, and clippy's `arithmetic_side_effects` flags them (verified). Use
  `checked_*` (sizes, inputs), `saturating_*` (actuators, measurements), `wrapping_*`
  (phases, angles as turns) or `overflowing_*`, the same vocabulary as §7.
- **Constants use `Q16::lit("...")` in a `const` item.** An out-of-range or malformed literal is
  a build error. Use `const_from_int` for integers.
- **Conversions:** `checked_from_num` (`None` for NaN, infinities and out-of-range values;
  verified), `saturating_from_num` where clamping is specified, `to_num::<f32>()` going out.
  Never use `from_num` on untrusted input. It panics on NaN and infinities, and on
  overflow it panics with debug assertions or wraps without them.
- **Mixed formats:** convert explicitly (`checked_to_num::<I8F8>()`). Widen multiplications
  through the next larger type inside a method (`I32F32`), never ad hoc at call sites.
- **Features:** `serde` serializes the raw representation compactly. `serde-str` (needs
  `std`) writes human-readable strings, but the two formats can't read each other's output,
  so pick one per protocol. `defmt` formats **on the device** through `Display`, so on
  bandwidth-limited links log `value.to_bits()` and decode on the host.
- `fixed` types already implement `Copy`, `Eq`, `Ord`, `Hash`, `Default`, `Display` and
  `bytemuck::Pod`, so newtypes over them can derive the full set (§18).

### 17.2 `ultraviolet`: float and SIMD geometry at the edge

```rust
#[cfg(feature = "float")]
mod float_edge {
    use super::{ConvertError, Q16, Vec3Q};
    use ultraviolet::Vec3;

    /// Fixed -> float is total.
    impl From<Vec3Q> for Vec3 {
        fn from(v: Vec3Q) -> Self { Self::new(v.x.to_num(), v.y.to_num(), v.z.to_num()) }
    }

    /// Float -> fixed is fallible: NaN, infinities and out-of-range values are rejected.
    impl TryFrom<Vec3> for Vec3Q {
        type Error = ConvertError;
        fn try_from(v: Vec3) -> Result<Self, ConvertError> {
            let c = |f: f32| Q16::checked_from_num(f).ok_or(ConvertError::OutOfRange);
            Ok(Self::new(c(v.x)?, c(v.y)?, c(v.z)?))
        }
    }
}

#[cfg(feature = "float")]
pub mod pose {
    use super::{ConvertError, Vec3Q};
    use ultraviolet::{Bivec3x4, Isometry3, Rotor3, Rotor3x4, Vec3, Vec3x4, f32x4};

    /// Scalar: one rigid transform, checked on the way back into fixed-point.
    pub fn transform(iso: Isometry3, p: Vec3Q) -> Result<Vec3Q, ConvertError> {
        Vec3Q::try_from(iso.transform_vec(Vec3::from(p)))
    }

    /// Wide SoA (4 lanes): `Vec3x4` stores x/y/z as `f32x4`, the `*x4` layout of §9.1.
    pub fn rotate4(r: Rotor3, xs: [f32; 4], ys: [f32; 4], zs: [f32; 4]) -> Vec3x4 {
        let v = Vec3x4::new(f32x4::from(xs), f32x4::from(ys), f32x4::from(zs));
        let s = f32x4::splat;
        let rw = Rotor3x4::new(s(r.s), Bivec3x4::new(s(r.bv.xy), s(r.bv.xz), s(r.bv.yz)));
        rw * v
    }
}
```

Rules:

- **Rotors, not quaternions or Euler angles**, and `Isometry3`/`Similarity3`, not raw `Mat4`,
  for rigid and similarity transforms. They stay normalised more easily and match the
  `Rotor3`/`Isometry3` vocabulary of the C linalg layer.
- **Batch with the wide types** (`Vec3x4`, `Vec3x8`, `Rotor3x4`) over SoA data instead of loops
  of scalars. Lane counts are part of the type, so the array chunks of §9.1 map onto them
  directly. Use `f32x4::from([f32; 4])` / `.to_array()` at the boundary, and `splat` to
  broadcast. (`Rotor3x4` has no `splat` in 0.10: build it from splatted parts as shown.)
- **The boundary is one `From`/`TryFrom` pair.** Fixed to float is `From` (total), float to
  fixed is `TryFrom` with a `thiserror` error. Nothing else converts between the two.
- **Comparisons:** `ultraviolet` types are `PartialEq` only (floats). Never use them as
  `Hash`/`Eq` keys. Compare against a tolerance in tests (`float_cmp` is denied), or convert to
  fixed first.
- Operators on `ultraviolet` types are allowed by the `arithmetic-side-effects-allowed` list in
  `clippy.toml` (§2.2), because float math cannot panic. Non-finite results are caught at the
  `TryFrom` boundary instead.
- **Interop:** enable `mint` to pass values to `glam`/`nalgebra`/`cgmath` APIs, `bytemuck` to
  upload to GPU buffers, and `serde` for scene files. Forward them as features of your crate
  (§18.2).
- Determinism-critical results (control outputs, stored or transmitted values) are computed in
  fixed point. `ultraviolet` results that leave the edge go through `TryFrom` and are tested
  against a fixed-point or `f64` reference model with an explicit tolerance.

---

## 18. Deriving Traits for Reuse

A type that implements the common traits works with every container, map, formatter,
serializer, test tool and generic API. A missing `Hash` or `Ord` forces wrapper types on
downstream crates. Derive **every trait that is semantically true**, and leave out only the
ones that would lie.

### 18.1 Policy by kind of type

| Kind | Derive | Never derive |
|---|---|---|
| Plain value (newtype, id, vector of `fixed`, unit) | `Debug, Clone, Copy, PartialEq, Eq, Hash`, plus `PartialOrd, Ord` if a total order makes sense, `Default` if the zero value is valid | `Default` when zero is invalid (use `NonZero*`/no default) |
| Fieldless enum, typestate tag, access-mode marker | `Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash` | `Default` (unless one variant really is the default; then `#[default]`) |
| Error enum | `Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error` (drop `Copy` if a variant holds a non-`Copy` source) | `Default` |
| Event / step / command enum | `Debug, Clone, Copy, PartialEq, Eq, Hash` + `#[must_use]` | |
| Bit flags (`bitflags!`) | `Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash` | |
| Wire image | `Debug, Clone, Copy` + zerocopy `FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned` | `PartialEq` on raw images with reserved bytes (compare validated views instead) |
| Float type (`ultraviolet`, `f32` fields) | `Debug, Clone, Copy, PartialEq, Default` | `Eq, Ord, Hash` (NaN makes them false) |
| Capability token, singleton, MMIO register, owner of a buffer or arena | `Debug` only | `Clone`, `Copy` (a copy duplicates exclusive access). Silence `missing_copy_implementations` with `#[expect(.., reason)]` |
| Secret (key, nonce, MAC state) | nothing; hand-written redacting `Debug` | `Debug`, `PartialEq` (use `subtle`), `Copy`, `Clone` (zeroize on drop) |

Beyond derives, implement the conversions by hand where they are true: `From`/`TryFrom` (to
and from arrays, wider and narrower types), `Display` for user-facing values,
`FromStr` for config inputs, `AsRef<[T]>`/`Borrow` for slice-like types, and `Sum`/`Product`
only when they can't overflow (otherwise give `checked_sum` a name). C-COMMON-TRAITS in the Rust
API Guidelines is the reference.

Derives are promises (§14.1): removing one later is a breaking change. Derive `Copy` only on
types whose representation will stay plain data, such as ids, tags, flags and small values. A type
that may later own a resource or a handle gets `Clone` without `Copy`.

### 18.2 Optional ecosystem traits behind features

Library crates forward ecosystem derives as **off-by-default features**, so users opt in
without paying for them otherwise:

```toml
[features]
default = []
float = ["dep:ultraviolet"]
serde = ["dep:serde", "fixed/serde", "heapless/serde", "bitflags/serde", "ultraviolet?/serde"]
defmt = ["dep:defmt", "fixed/defmt", "heapless/defmt"]
```

```rust
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Vec3Q { /* ... */ }
```

- Forward the feature to every dependency whose types appear in your fields (`fixed/serde`,
  `heapless/serde`). Use `dep?/feature` for optional dependencies.
- Other candidates are `arbitrary::Arbitrary` (fuzzing), `bytemuck::{Pod, Zeroable}` (GPU and DMA
  buffers), `zerocopy` (wire, §11), `num-traits` and `mint` (math interop).
- CI runs clippy and the tests with `--no-default-features` **and** `--all-features`, so every
  `cfg_attr` derive is compiled.

### 18.3 Derives add bounds to generic parameters

`#[derive(Clone)]` on `struct Id<T>` generates `impl<T: Clone> Clone for Id<T>`, even if `T`
appears only in `PhantomData`. So `Id<NotCopy>` is not `Copy` (verified with a
`compile_fail,E0277` doctest). Two fixes:

- Derive the full set on every **tag** type (typestate states, access modes, §3.2/§12.2), so the
  generated bounds are always satisfied.
- For ids and handles that must work with *any* `T`, write the impls by hand without bounds:

```rust
pub struct ManualId<T> { raw: u32, _t: PhantomData<fn() -> T> }

impl<T> Clone for ManualId<T> { fn clone(&self) -> Self { *self } }
impl<T> Copy for ManualId<T> {}
impl<T> PartialEq for ManualId<T> { fn eq(&self, o: &Self) -> bool { self.raw == o.raw } }
impl<T> Eq for ManualId<T> {}
impl<T> PartialOrd for ManualId<T> {
    fn partial_cmp(&self, o: &Self) -> Option<core::cmp::Ordering> { Some(self.cmp(o)) }
}
impl<T> Ord for ManualId<T> { fn cmp(&self, o: &Self) -> core::cmp::Ordering { self.raw.cmp(&o.raw) } }
impl<T> Hash for ManualId<T> { fn hash<H: core::hash::Hasher>(&self, h: &mut H) { self.raw.hash(h) } }
impl<T> Debug for ManualId<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("ManualId").field(&self.raw).finish()
    }
}
```

Hand-written impls must stay consistent: `Eq` with `Hash` (equal values hash equally), and
`PartialOrd` with `Ord` (`partial_cmp` returns `Some(self.cmp(o))`). Clippy's
`derived_hash_with_manual_eq` and `derive_ord_xor_partial_ord` (on by default) catch mixed
derive/manual pairs.

### 18.4 Lock the trait set in at compile time

A field change (adding an `f32`, a `Vec`, a `Cell`) can silently drop `Eq`, `Hash`, `Copy` or
`Send`, and downstream code breaks somewhere else. Assert the contract next to the type, a
type-system rung of the ladder:

```rust
/// "Plain value" contract: freely copied, compared, hashed, sent and shared.
const fn assert_value<T: Debug + Copy + Eq + Hash + Send + Sync + Unpin + 'static>() {}
/// Usable as an ordered key (`BTreeMap`, sorting, binary search).
const fn assert_key<T: Debug + Copy + Ord + Hash + Send + Sync + 'static>() {}

const _: () = {
    assert_value::<Vec3Q>();
    assert_value::<Handle>();
    assert_value::<Flags>();
    assert_key::<SensorId>();
    assert_key::<State>();
    assert_key::<ManualId<NotCopy>>();   // proves the hand-written impls carry no bounds
};
```

When this was introduced, it caught `Flags` (no `Hash`) and the `dense_enum!` enums (no
`Ord`/`Hash`) in this guide's own examples. The `missing_copy_implementations` lint (§2.1)
then found nine types that could be `Copy`. Eight gained it (six tag enums, `Step` and
`LinkError`). The capability token `Uart0` got an `#[expect]` with a reason.

---

## 19. Review Checklist

- [ ] Every invariant sits on the highest possible rung of the ladder (§1).
- [ ] States and protocols are typestate with sealed markers; generic impls are bounded on the
      public markers; doctests prove misuse fails to compile (§3.2).
- [ ] Const-generic assertions are **referenced** from constructors (§4.2).
- [ ] No `unwrap`/`expect`/`panic!`/indexing outside tests; every `#[expect]` gives a `reason`.
- [ ] Errors are `thiserror` enums with data, `#[non_exhaustive]` when public; failures leave
      state unchanged (§5).
- [ ] Early returns, `bool::ok_or`/`toggle`, `let-else`, `if let` chains and match guards
      (`1.95`), Rust 2024 destructuring (`as_array`, `array_windows`, `!`), `map_or_default`, and
      `core::cfg_select!`; nesting within `excessive_nesting` (§6).
- [ ] No bare arithmetic on external values; no `as`; use `1.97` bit ops (`lowest_one`,
      `highest_one`, `isolate_lowest_one`, `isolate_highest_one`, `bit_width`) instead of bit-hacks (§7, §16.1).
- [ ] No allocation outside start-up/edges; capacity in the type; `core::alloc::Allocator` /
      `NumBuffer` where custom allocators or formatting are needed (§8).
- [ ] Per-kind data is in enum-indexed tables; behaviour uses exhaustive `match` (§9).
- [ ] No implicit global state (a control block is passed instead); `static mut` only in a
      run-once entry function; atomics from `portable-atomic` (except memory shared outside
      the build) and name their ordering; lock-free before locks, read-mostly locks before
      `Mutex`; const-bounded collections are `heapless`; lock-free code is loom/Miri-tested
      (§10).
- [ ] Wire data uses zerocopy views, bitbybit fields and `bitflags::from_bits`, behind a
      private-field validated view; the four layers are checked separately (§11).
- [ ] `unsafe` is confined to boundary modules, one op per block, with a `SAFETY` comment, and
      wrapped in a safe typed API (§12).
- [ ] `asm!` kernels have a portable fallback with the same signature (also under `cfg(miri)`)
      and an equivalence test (§12.4).
- [ ] Measurements carry validity and timestamps; secrets use constant-time comparisons and
      zeroize on drop (§16).
- [ ] Deterministic math uses `fixed` newtypes with named overflow policy; `ultraviolet` stays
      behind a feature and crosses into fixed only through `TryFrom` (§17).
- [ ] Every public type derives all truthful common traits, forwards `serde`/`defmt` as
      features, and asserts its trait contract at compile time; tokens are not `Copy` (§18).
- [ ] Each new dependency names the gap it closes; features are additive and every
      combination builds (§13).
- [ ] Unsafe code is unwind-safe (`core::mem::DropGuard` preferred over custom guards); drop
      order that soundness depends on is written down; `Send`/`Sync` are asserted, not
      inherited by accident (§12.1).
- [ ] Generic shells forward to non-generic cores; traits stay object-safe or sealed; no
      accidental breaking changes (§14, §14.1).
- [ ] Tests include compile-fail cases, a reference model, mutants killed, and both profiles (§15).
