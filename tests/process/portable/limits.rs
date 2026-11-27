//! An operation that meets a system limit is refused with nothing
//! changed, on each Linux primary: a `MemMap` fails with
//! `LimitReached` and `NoEffect`, its granules still reserved and
//! mappable once the limit allows; at the limit of descriptors, an
//! operation that needs a duplicate is rejected at `submit`, intact, and
//! an open fails with `NoEffect`, creating no file; a `VmCommit` past
//! the data limit fails with `NoEffect`, the access it gave part of the
//! range taken back; on io_uring, a zero-copy send and pinning a slab
//! at the locked-memory limit fail, sending and pinning nothing; and
//! writes, preallocations, copies and splices past the file-size limit
//! (`RLIMIT_FSIZE`) fail with `LimitReached` and `NoEffect` once
//! `ProcessControlBlock::ignore_file_size_signal` was called; without it,
//! forked children show which of them `SIGXFSZ` ends.
//!
//! The descriptor limit, file-size write limit and failed socket setup cases run on the kqueue
//! and pool-only primaries on Apple and BSD. FreeBSD also pins the opt-in
//! for creating or truncating opens that can change a file at the descriptor limit,
//! and on UFS the opt-in for reservations that can back blocks at the file-size limit.
//!
//! It runs as its own process with no test harness (`harness = false` in
//! `Cargo.toml`): it lowers limits of the whole process, the address
//! space (`RLIMIT_AS`), descriptors (`RLIMIT_NOFILE`), data
//! (`RLIMIT_DATA`), locked memory (`RLIMIT_MEMLOCK`) and the table of
//! mappings, which would fail the harness's other tests running beside
//! it.
#![allow(
    unsafe_code,
    reason = "sets process limits and makes a memfd and mappings through libc, which have no safe wrapper here"
)]
#![cfg_attr(
    any(target_os = "linux", kqueue),
    expect(clippy::print_stdout, reason = "reports what it checked, as the harness would")
)]

extern crate alloc;

fn main() {
    #[cfg(target_os = "linux")]
    linux::run();
    #[cfg(kqueue)]
    unix::run_kqueue();
}

#[cfg(target_os = "linux")]
#[expect(
    clippy::arithmetic_side_effects,
    reason = "test arithmetic on page counts and sizes far from overflow"
)]
#[path = "../linux/limits.rs"]
mod linux;

#[cfg(any(target_os = "linux", kqueue))]
#[path = "../unix/limits.rs"]
mod unix;
