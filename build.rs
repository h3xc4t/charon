//! Selects kqueue on targets with `EVFILT_USER`, event ports on 64-bit
//! illumos and Solaris, names the BSDs whose UDP
//! sends and receives carry the IPv4 address alone (`IP_SENDSRCADDR`,
//! `IP_RECVDSTADDR`) as `bsd_dstaddr` and the systems with kernel AIO as
//! `posix_aio`, the systems with no direct I/O open mode as `no_direct_io`,
//! enables Darwin sends
//! where the macOS deployment ABI supplies `MSG_NOSIGNAL`, and compiles the
//! CryptoKit shim of the macOS `quic` provider.

use std::process::Command;

/// The shim's Swift source.
const SWIFT_SOURCE: &str = "src/sys/unix/cryptokit.swift";
/// The first macOS release with CryptoKit.
const CRYPTOKIT_MACOS: (u32, u32) = (10, 15);

fn main() {
    println!("cargo::rustc-check-cfg=cfg(kqueue)");
    println!("cargo::rustc-check-cfg=cfg(darwin_msg_nosignal)");
    println!("cargo::rustc-check-cfg=cfg(bsd_dstaddr)");
    println!("cargo::rustc-check-cfg=cfg(posix_aio)");
    println!("cargo::rustc-check-cfg=cfg(no_direct_io)");
    println!("cargo::rustc-check-cfg=cfg(event_ports)");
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
    }
    if os == "freebsd" || os == "netbsd" || os == "openbsd" {
        println!("cargo::rustc-cfg=bsd_dstaddr");
    }
    if os == "freebsd" || os == "netbsd" || os == "macos" {
        println!("cargo::rustc-cfg=posix_aio");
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
    // Only a macOS host has swiftc and the SDK; a cross build checks without
    // linking.
    let host = std::env::var("HOST").unwrap_or_default();
    if std::env::var_os("CARGO_FEATURE_QUIC").is_some()
        && host.ends_with("-apple-darwin")
        && let Err(message) = cryptokit(deployment)
    {
        println!("cargo::error={message}");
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

/// Compiles the Swift shim into a static library and links it with the
/// Swift runtime and CryptoKit.
fn cryptokit(deployment: Option<(u32, u32)>) -> Result<(), String> {
    println!("cargo::rerun-if-changed={SWIFT_SOURCE}");
    let (major, minor) = deployment.ok_or("cannot read the macOS deployment target from rustc")?;
    if (major, minor) < CRYPTOKIT_MACOS {
        return Err(format!(
            "the quic feature on macOS uses CryptoKit, which needs MACOSX_DEPLOYMENT_TARGET 10.15 or later; it is {major}.{minor}"
        ));
    }
    let arch = match std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default().as_str() {
        "aarch64" => "arm64",
        "x86_64" => "x86_64",
        other => return Err(format!("no Swift target for the {other} architecture")),
    };
    let target = format!("{arch}-apple-macosx{major}.{minor}");
    let out = std::env::var("OUT_DIR").map_err(|_| "OUT_DIR is not set")?;
    let library = format!("{out}/libcharon_cryptokit.a");
    swiftc(&[
        "-emit-library",
        "-static",
        "-parse-as-library",
        "-O",
        "-module-name",
        "CharonCryptoKit",
        "-target",
        &target,
        "-o",
        &library,
        SWIFT_SOURCE,
    ])?;
    println!("cargo::rustc-link-search=native={out}");
    println!("cargo::rustc-link-lib=static=charon_cryptokit");
    // The Swift runtime and its back-deployment libraries.
    let info = swiftc(&["-print-target-info", "-target", &target])?;
    for key in ["runtimeLibraryPaths", "runtimeLibraryImportPaths"] {
        for path in json_strings(&info, key) {
            println!("cargo::rustc-link-search=native={path}");
        }
    }
    println!("cargo::rustc-link-lib=framework=CryptoKit");
    println!("cargo::rustc-link-lib=framework=Foundation");
    Ok(())
}

/// Runs `xcrun --sdk macosx swiftc` and returns its standard output.
fn swiftc(args: &[&str]) -> Result<String, String> {
    let output =
        Command::new("xcrun").args(["--sdk", "macosx", "swiftc"]).args(args).output().map_err(
            |error| {
                format!("cannot run xcrun swiftc (install the Xcode command line tools): {error}")
            },
        )?;
    if !output.status.success() {
        return Err(format!("swiftc failed: {}", String::from_utf8_lossy(&output.stderr).trim()));
    }
    String::from_utf8(output.stdout).map_err(|_| "swiftc printed invalid UTF-8".into())
}

/// The strings of the array named `key` in `swiftc -print-target-info`
/// output; its paths hold no quotes or escapes.
fn json_strings<'a>(json: &'a str, key: &str) -> impl Iterator<Item = &'a str> {
    let array = json
        .split_once(&format!("\"{key}\""))
        .and_then(|(_, rest)| rest.split_once('['))
        .and_then(|(_, rest)| rest.split_once(']'))
        .map_or("", |(array, _)| array);
    array.split('"').skip(1).step_by(2)
}
