//! A signal sent to the whole process, the way a service manager stops a
//! service (`kill -TERM <pid>`), ends a `SignalWait` on each native primary.
//!
//! It runs as its own process with no test harness (`harness = false` in
//! `Cargo.toml`): the kernel hands a process-directed signal to any thread
//! that does not block it, so every thread must block `SIGTERM`, and the
//! test harness starts threads of its own that this test cannot reach.
//! Here `main` blocks it before any other thread exists, and threads the
//! engines start inherit the mask.
//!
//! Failing is panicking: a `SIGTERM` delivered the usual way would end the
//! process instead, which fails the test too.
#![cfg_attr(
    any(target_os = "linux", target_os = "macos", target_os = "freebsd", target_os = "dragonfly"),
    expect(clippy::print_stdout, reason = "reports what it checked, as the harness would")
)]

fn main() {
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "dragonfly"
    ))]
    native::run();
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "dragonfly"
))]
#[path = "sigterm/native.rs"]
mod native;
