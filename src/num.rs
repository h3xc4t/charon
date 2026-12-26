//! The crate's only numeric `as` casts, each provably lossless.

// Every supported target has a pointer width of at least 32 bits, so
// `u32 -> usize` never truncates.
const _: () = assert!(usize::BITS >= u32::BITS, "usize must hold every u32");

/// Widens a `u32` to `usize`.
#[expect(
    clippy::as_conversions,
    reason = "lossless: usize is at least 32 bits (asserted above); `From` is not implemented"
)]
pub(crate) const fn usize_from(value: u32) -> usize {
    value as usize
}

/// `size_of::<T>()` as the `u32` a native length argument takes; a type
/// too large fails to compile.
#[cfg(any(
    windows,
    target_os = "linux",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    target_vendor = "apple"
))]
#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "lossless: the size is asserted at compile time"
)]
pub(crate) const fn size_u32<T>() -> u32 {
    const { assert!(size_of::<T>() <= usize_from(u32::MAX)) };
    size_of::<T>() as u32
}

/// [`size_u32`] for the type of `value`.
#[cfg(all(feature = "crypto", any(target_os = "linux", target_os = "freebsd")))]
pub(crate) const fn size_u32_of<T>(_value: &T) -> u32 {
    size_u32::<T>()
}

/// `size_of::<T>()` as the `i32` a Winsock length argument takes; a type
/// too large fails to compile.
#[cfg(windows)]
pub(crate) const fn size_i32<T>() -> i32 {
    const { assert!(size_of::<T>() <= usize_from(i32::MAX.cast_unsigned())) };
    size_u32::<T>().cast_signed()
}

/// `size_of::<T>()` as the `u8` a BSD-style `sa_len` holds; a type too
/// large fails to compile.
#[cfg(any(target_os = "freebsd", target_os = "netbsd", target_os = "dragonfly"))]
#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "lossless: the size is asserted at compile time"
)]
pub(crate) const fn size_u8<T>() -> u8 {
    const { assert!(size_of::<T>() <= 255) };
    size_of::<T>() as u8
}

/// Narrows a `usize` constant to `u32`. Call it inside `const { }`, where an
/// out-of-range value fails to compile.
#[cfg(any(kqueue, windows, event_ports))]
#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "lossless: the range is asserted"
)]
pub(crate) const fn const_u32(value: usize) -> u32 {
    assert!(value <= usize_from(u32::MAX));
    value as u32
}

/// Narrows a `u32` constant to `i32`. Call it inside `const { }`, where an
/// out-of-range value fails to compile.
#[cfg(windows)]
pub(crate) const fn const_i32(value: u32) -> i32 {
    assert!(value <= i32::MAX.cast_unsigned());
    value.cast_signed()
}

// Every supported target has a pointer width of at most 64 bits, so
// `usize -> u64` never truncates.
const _: () = assert!(usize::BITS <= u64::BITS, "usize must fit in u64");

/// Widens a `usize` to `u64`.
#[expect(
    clippy::as_conversions,
    reason = "lossless: usize is at most 64 bits (asserted above); `From` is not implemented"
)]
pub(crate) const fn u64_from_usize(value: usize) -> u64 {
    value as u64
}

/// Narrows a `u64` that came from a `usize`, or any on the 64-bit event-port
/// builds, whose `portev_user` carries a whole completion cookie.
#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "lossless: the value came from a `usize`, or `usize` has 64 bits"
)]
pub(crate) const fn usize_from_u64(value: u64) -> usize {
    value as usize
}

/// A number that other programs cannot foresee, for names that must not be
/// taken. It is no key.
#[cfg(windows)]
pub(crate) fn random() -> u64 {
    use core::hash::{BuildHasher as _, Hasher as _};
    std::hash::RandomState::new().build_hasher().finish()
}

#[cfg(test)]
#[path = "../tests/unit/portable/num/u64.rs"]
mod u64_tests;

#[cfg(kani)]
#[path = "../tests/kani/portable/num/u64.rs"]
mod u64_proofs;

/// Widens a `u8` to `u32` in a `const fn`, where `From` cannot be called.
#[expect(clippy::as_conversions, reason = "lossless: u32 holds every u8")]
pub(crate) const fn u32_from_u8(value: u8) -> u32 {
    value as u32
}

/// Widens a `u16` to `u32` in a `const fn`.
#[cfg(target_os = "linux")]
#[expect(clippy::as_conversions, reason = "lossless: u32 holds every u16")]
pub(crate) const fn u32_from_u16(value: u16) -> u32 {
    value as u32
}

/// Returns `AF_VSOCK` as Apple's `sa_family_t` (`u8`).
#[cfg(target_vendor = "apple")]
#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "lossless: Apple `AF_VSOCK` is asserted to fit `sa_family_t` (`u8`)"
)]
pub(crate) const fn apple_vsock_family() -> libc::sa_family_t {
    const _: () = assert!(libc::AF_VSOCK >= 0 && libc::AF_VSOCK <= 255);
    libc::AF_VSOCK as libc::sa_family_t
}

/// Returns `AF_NETLINK` as Linux `sa_family_t` (`u16`).
#[cfg(target_os = "linux")]
#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "lossless: Linux `AF_NETLINK` is asserted to fit `sa_family_t` (`u16`)"
)]
pub(crate) const fn netlink_family() -> libc::sa_family_t {
    const _: () = assert!(libc::AF_NETLINK >= 0 && libc::AF_NETLINK <= 0xffff);
    libc::AF_NETLINK as libc::sa_family_t
}

/// Returns the `AF_CAN` value used in a `sockaddr_can`.
#[cfg(target_os = "linux")]
#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "lossless: Linux AF_CAN fits the asserted sa_family_t field"
)]
pub(crate) const fn can_family() -> libc::sa_family_t {
    const _: () = assert!(libc::AF_CAN >= 0 && libc::AF_CAN <= 0xffff);
    libc::AF_CAN as libc::sa_family_t
}

/// Returns NetBSD's `AF_CAN` value from `<sys/socket.h>`.
#[cfg(target_os = "netbsd")]
pub(crate) const fn can_family() -> libc::sa_family_t {
    35
}

/// Returns the `AF_CAN` number used to decode a socket name.
#[cfg(target_os = "linux")]
pub(crate) const fn can_family_number() -> libc::c_int {
    libc::AF_CAN
}

/// Returns NetBSD's `AF_CAN` number from `<sys/socket.h>`.
#[cfg(target_os = "netbsd")]
pub(crate) const fn can_family_number() -> libc::c_int {
    35
}

/// Returns the target's `AF_CAN` as a rustix address family.
#[cfg(target_os = "linux")]
pub(crate) const fn can_address_family() -> rustix::net::AddressFamily {
    rustix::net::AddressFamily::CAN
}

/// Returns NetBSD's `AF_CAN` as a rustix address family.
#[cfg(target_os = "netbsd")]
pub(crate) const fn can_address_family() -> rustix::net::AddressFamily {
    rustix::net::AddressFamily::from_raw(35)
}

/// Returns `AF_BLUETOOTH` as a rustix address family.
#[cfg(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "AF_BLUETOOTH is asserted to fit rustix's u16 family field"
)]
pub(crate) const fn bluetooth_address_family() -> rustix::net::AddressFamily {
    const _: () = assert!(libc::AF_BLUETOOTH >= 0 && libc::AF_BLUETOOTH <= 0xffff);
    rustix::net::AddressFamily::from_raw(libc::AF_BLUETOOTH as u16)
}

/// Returns `AF_BLUETOOTH` in the target `sockaddr` family field.
#[cfg(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "AF_BLUETOOTH is asserted to fit the target sockaddr family field"
)]
pub(crate) const fn bluetooth_sockaddr_family() -> libc::sa_family_t {
    #[cfg(target_os = "linux")]
    const _: () = assert!(libc::AF_BLUETOOTH >= 0 && libc::AF_BLUETOOTH <= 0xffff);
    #[cfg(any(target_os = "freebsd", target_os = "netbsd", target_os = "dragonfly"))]
    const _: () = assert!(libc::AF_BLUETOOTH >= 0 && libc::AF_BLUETOOTH <= 0xff);
    libc::AF_BLUETOOTH as libc::sa_family_t
}

/// Returns `AF_ROUTE` as `rustix::net::AddressFamily`.
#[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "lossless: `AF_ROUTE` is asserted to fit `u16`"
)]
pub(crate) const fn route_address_family() -> rustix::net::AddressFamily {
    const _: () = assert!(libc::AF_ROUTE >= 0 && libc::AF_ROUTE <= 0xffff);
    rustix::net::AddressFamily::from_raw(libc::AF_ROUTE as u16)
}

/// Returns `RTM_VERSION` as `u8`.
#[cfg(kqueue)]
#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "lossless: `RTM_VERSION` is asserted to fit `u8`"
)]
pub(crate) const fn rtm_version() -> u8 {
    const _: () = assert!(libc::RTM_VERSION >= 0 && libc::RTM_VERSION <= 0xff);
    libc::RTM_VERSION as u8
}

/// `RTM_VERSION`, which libc lacks here.
#[cfg(any(target_os = "illumos", target_os = "solaris"))]
pub(crate) const fn rtm_version() -> u8 {
    3
}

/// Returns `AF_INET` and `AF_INET6` as `u32` for typed protocol selection.
#[cfg(any(kqueue, target_os = "illumos", target_os = "solaris"))]
#[expect(
    clippy::as_conversions,
    reason = "lossless: `AF_INET` and `AF_INET6` are small non-negative constants"
)]
pub(crate) const fn inet_families_u32() -> (u32, u32) {
    const _: () = assert!(libc::AF_INET >= 0 && libc::AF_INET6 >= 0);
    (libc::AF_INET as u32, libc::AF_INET6 as u32)
}

/// Widens a `u16` to `usize` in a `const fn`, where `From` cannot be called.
#[cfg_attr(
    not(feature = "crypto"),
    expect(dead_code, reason = "used by TLS record header arithmetic under feature `crypto`")
)]
#[expect(clippy::as_conversions, reason = "lossless: usize is at least 32 bits (asserted above)")]
pub(crate) const fn usize_from_u16(value: u16) -> usize {
    value as usize
}

/// The `MADV_*` number of `advice`, for io_uring's 32-bit advice field.
#[cfg(target_os = "linux")]
#[expect(
    clippy::as_conversions,
    reason = "lossless: rustix's `Advice` is a fieldless `repr(u32)` enum of the `MADV_*` values"
)]
pub(crate) const fn madvise_code(advice: rustix::mm::Advice) -> u32 {
    advice as u32
}

/// Splits a 64-bit value into its low and high 32-bit halves (the two
/// offset fields of an `OVERLAPPED`).
#[cfg_attr(
    not(any(windows, test)),
    expect(dead_code, reason = "only the Windows drivers split offsets")
)]
pub(crate) fn split_u64(value: u64) -> (u32, u32) {
    let low = u32::try_from(value & u64::from(u32::MAX)).unwrap_or(0);
    let high = value.checked_shr(u32::BITS).and_then(|high| u32::try_from(high).ok()).unwrap_or(0);
    (low, high)
}

/// Rounds a duration up to whole milliseconds, and to at least one.
///
/// rustix encodes a kqueue timer whose millisecond part is zero as whole
/// seconds, which would drop a sub-millisecond part; rounding up keeps the
/// timer from firing early.
#[cfg_attr(
    not(any(kqueue, test)),
    expect(dead_code, reason = "only the kqueue driver rounds timers")
)]
pub(crate) fn round_up_to_millis(duration: core::time::Duration) -> core::time::Duration {
    use core::time::Duration;
    let nanos = duration.subsec_nanos() % 1_000_000;
    let rounded = match 1_000_000_u32.checked_sub(nanos) {
        Some(1_000_000) | None => duration,
        Some(missing) => duration.saturating_add(Duration::from_nanos(u64::from(missing))),
    };
    rounded.max(Duration::from_millis(1))
}

/// The index of the element at address `entry` in an array of `len`
/// elements of `size` bytes starting at address `base`, or `None` if
/// `entry` does not point exactly at one.
#[cfg_attr(
    not(any(windows, test)),
    expect(dead_code, reason = "only the IOCP driver maps packets to slots")
)]
pub(crate) fn element_index(base: usize, entry: usize, size: usize, len: usize) -> Option<usize> {
    let offset = entry.checked_sub(base)?;
    if offset.checked_rem(size)? != 0 {
        return None;
    }
    let index = offset.checked_div(size)?;
    (index < len).then_some(index)
}

/// The whole pages of `page` bytes (a power of two) that `madvise(2)`
/// covers for `capacity` bytes at `address`, as `(start, len)` with
/// `len <= u32::MAX`: the buffer itself when it is whole pages, and with
/// `round_out` the pages it touches. `None` for an empty buffer, a
/// buffer that is not whole pages without `round_out`, or a range past
/// the address space or `u32::MAX` bytes.
#[cfg_attr(
    not(any(target_os = "linux", kqueue, event_ports, windows, test, kani)),
    expect(dead_code, reason = "no backend advises memory on this target")
)]
pub(crate) fn page_span(
    address: usize,
    capacity: usize,
    page: usize,
    round_out: bool,
) -> Option<(usize, u32)> {
    if capacity == 0 || !page.is_power_of_two() {
        return None;
    }
    let mask = page.wrapping_sub(1);
    let start = address & !mask;
    let end = address.checked_add(capacity)?;
    let rounded_end = end.checked_add(mask)? & !mask;
    if !round_out && (start != address || rounded_end != end) {
        return None;
    }
    let len = u32::try_from(rounded_end.checked_sub(start)?).ok()?;
    Some((start, len))
}

/// A nonempty addressable extent whose offset and length are whole pages.
/// Returns its length in the IOMMUFD ABI representation without an overflowing end.
#[cfg(any(target_os = "linux", kani))]
pub(crate) fn aligned_extent(capacity: usize, offset: u64, page: usize) -> Option<u64> {
    if !page.is_power_of_two()
        || capacity == 0
        || isize::try_from(capacity).is_err()
        || !capacity.is_multiple_of(page)
        || !offset.is_multiple_of(u64::try_from(page).ok()?)
    {
        return None;
    }
    let length = u64::try_from(capacity).ok()?;
    offset.checked_add(length)?;
    Some(length)
}

/// Offset of a FreeBSD netmap packet buffer wholly inside the shared mapping.
/// Index zero and one are reserved by netmap.
#[cfg(any(target_os = "freebsd", kani))]
pub(crate) fn netmap_buffer_offset(
    base: usize,
    size: usize,
    index: u32,
    mapped: usize,
) -> Option<usize> {
    if index < 2 {
        return None;
    }
    let index = usize::try_from(index).ok()?;
    let offset = index.checked_mul(size)?.checked_add(base)?;
    (offset.checked_add(size)? <= mapped).then_some(offset)
}

#[cfg(test)]
#[path = "../tests/unit/portable/num.rs"]
mod tests;

/// Kani proofs: `cargo kani --lib` (see `docs/verification.md`).
#[cfg(kani)]
#[path = "../tests/kani/portable/num.rs"]
mod proofs;
