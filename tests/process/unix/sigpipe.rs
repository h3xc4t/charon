//! A send to a closed peer must return a completion without raising
//! SIGPIPE. This executable restores the default disposition to check it.

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "dragonfly"
))]
fn main() {
    native::run();
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "dragonfly"
)))]
const fn main() {}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "dragonfly"
))]
#[path = "sigpipe/native.rs"]
mod native;
