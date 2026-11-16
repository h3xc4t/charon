//! Emits `cfg(kqueue)` for the targets whose kqueue has `EVFILT_USER`, which
//! the kqueue driver needs for wakeups.

fn main() {
    println!("cargo::rustc-check-cfg=cfg(kqueue)");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let vendor = std::env::var("CARGO_CFG_TARGET_VENDOR").unwrap_or_default();
    if vendor == "apple" || os == "freebsd" || os == "dragonfly" {
        println!("cargo::rustc-cfg=kqueue");
    }
}
