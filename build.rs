//! Selects kqueue on targets with `EVFILT_USER`, event ports on 64-bit
//! illumos and Solaris, names the BSDs whose UDP
//! sends and receives carry the IPv4 address alone (`IP_SENDSRCADDR`,
//! `IP_RECVDSTADDR`) as `bsd_dstaddr` and the systems with kernel AIO as
//! `posix_aio`, the systems with no direct I/O open mode as `no_direct_io`,
//! the ones with extended attribute calls as `xattr`, those that can read them
//! whole as `xattr_read`, the ones whose futex call counts the waiters it
//! wakes as `futex`, and enables Darwin sends where the macOS deployment ABI supplies `MSG_NOSIGNAL`.

use std::process::Command;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(kqueue)");
    println!("cargo::rustc-check-cfg=cfg(darwin_msg_nosignal)");
    println!("cargo::rustc-check-cfg=cfg(bsd_dstaddr)");
    println!("cargo::rustc-check-cfg=cfg(posix_aio)");
    println!("cargo::rustc-check-cfg=cfg(no_direct_io)");
    println!("cargo::rustc-check-cfg=cfg(event_ports)");
    println!("cargo::rustc-check-cfg=cfg(xattr)");
    println!("cargo::rustc-check-cfg=cfg(xattr_read)");
    println!("cargo::rustc-check-cfg=cfg(futex)");
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let vendor = std::env::var("CARGO_CFG_TARGET_VENDOR").unwrap_or_default();
    if vendor == "apple"
        || os == "freebsd"
        || os == "dragonfly"
        || os == "netbsd"
        || os == "openbsd"
    {
        println!("cargo::rustc-cfg=kqueue");
    }
    // An event carries its operation's 64-bit cookie in `portev_user`.
    let wide = std::env::var("CARGO_CFG_TARGET_POINTER_WIDTH").is_ok_and(|width| width == "64");
    if (os == "illumos" || os == "solaris") && wide {
        println!("cargo::rustc-cfg=event_ports");
        println!("cargo::rustc-cfg=xattr_read");
    }
    if os == "freebsd" || os == "netbsd" || os == "openbsd" {
        println!("cargo::rustc-cfg=bsd_dstaddr");
    }
    if os == "freebsd" || os == "netbsd" || os == "macos" {
        println!("cargo::rustc-cfg=posix_aio");
    }
    if vendor == "apple" || ["linux", "freebsd", "netbsd", "windows"].contains(&os.as_str()) {
        println!("cargo::rustc-cfg=xattr");
        println!("cargo::rustc-cfg=xattr_read");
    }
    if os == "linux" || os == "netbsd" || os == "openbsd" || os == "redox" {
        println!("cargo::rustc-cfg=futex");
    }
    // illumos and Solaris offer only the per-file directio(3C) advice.
    if os == "openbsd" || os == "illumos" || os == "solaris" || os == "redox" {
        println!("cargo::rustc-cfg=no_direct_io");
    }
    if os != "macos" {
        return;
    }
    let deployment = macos_deployment();
    if deployment.is_some_and(|(major, _)| major >= 11) {
        println!("cargo::rustc-cfg=darwin_msg_nosignal");
    }
}

/// The target's `MACOSX_DEPLOYMENT_TARGET` as (major, minor).
fn macos_deployment() -> Option<(u32, u32)> {
    let rustc = std::env::var_os("RUSTC")?;
    let target = std::env::var_os("TARGET")?;
    let output = Command::new(rustc)
        .args(["--print", "deployment-target", "--target"])
        .arg(target)
        .output()
        .ok()?;
    output.status.success().then_some(())?;
    let setting = core::str::from_utf8(&output.stdout).ok()?;
    let version = setting.trim().strip_prefix("MACOSX_DEPLOYMENT_TARGET=")?;
    let mut parts = version.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().map_or(Some(0), |minor| minor.parse().ok())?;
    Some((major, minor))
}
