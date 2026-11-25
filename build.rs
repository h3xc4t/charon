//! Selects kqueue on targets with `EVFILT_USER` and enables Darwin sends
//! where the macOS deployment ABI supplies `MSG_NOSIGNAL`.

fn main() {
    println!("cargo::rustc-check-cfg=cfg(kqueue)");
    println!("cargo::rustc-check-cfg=cfg(darwin_msg_nosignal)");
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let vendor = std::env::var("CARGO_CFG_TARGET_VENDOR").unwrap_or_default();
    if vendor == "apple" || os == "freebsd" || os == "dragonfly" {
        println!("cargo::rustc-cfg=kqueue");
    }
    if os == "macos" && macos_deployment_major().is_some_and(|major| major >= 11) {
        println!("cargo::rustc-cfg=darwin_msg_nosignal");
    }
}

fn macos_deployment_major() -> Option<u32> {
    let rustc = std::env::var_os("RUSTC")?;
    let target = std::env::var_os("TARGET")?;
    let output = std::process::Command::new(rustc)
        .args(["--print", "deployment-target", "--target"])
        .arg(target)
        .output()
        .ok()?;
    output.status.success().then_some(())?;
    let setting = core::str::from_utf8(&output.stdout).ok()?;
    let version = setting.trim().strip_prefix("MACOSX_DEPLOYMENT_TARGET=")?;
    version.split('.').next()?.parse().ok()
}
