use core::fmt::Write as _;

use super::tests::shown;

macro_rules! filters {
    ($($filter:ident $([$platform:meta])? => $cells:literal),+ $(,)?) => {{
        $(
            #[cfg(all(kqueue $(, $platform)?))]
            let _ = libc::$filter;
        )+
        [$( (stringify!($filter), $cells) ),+]
    }};
}

#[test]
fn the_kqueue_inventory_in_the_docs_is_current() {
    // The Rust binding checks cover filter constants. The availability cells
    // also report where a kernel implements the corresponding filter.
    let filters = filters![
        EVFILT_READ => "yes | yes | yes | yes | yes | `Read`, `Recv`, `Accept`, `PollReady`",
        EVFILT_WRITE => "yes | yes | yes | yes | yes | `Write`, `Send`, `Connect`, `PollReady`",
        EVFILT_TIMER => "yes | yes | yes | yes | yes | `Timeout`",
        EVFILT_VNODE => "yes | yes | yes | yes | yes | `WatchVnode` on all kqueue targets",
        EVFILT_SIGNAL => "yes | yes | yes | yes | yes | `SignalWait`; also `BsdKernelAio` on NetBSD and `DarwinPosixAio` on macOS before 26 (with a claimed signal)",
        EVFILT_USER => "yes | yes | yes | yes | yes | Internal wakeup",
        EVFILT_AIO => "macOS 26+ | yes | constant only | constant only | constant only | `Read`, `Write`, `ReadDirect`, `WriteDirect`, `ReadvDirect`, `WritevDirect` and `FsSync` through `BsdKernelAio` on FreeBSD and `DarwinPosixAio` on macOS 26+ (`ReadvDirect` and `WritevDirect` on macOS 27+)",
        EVFILT_PROC => "yes | yes | yes | yes | yes | `WaitChild` (`NOTE_EXIT`)",
        EVFILT_FS [not(target_os = "openbsd")] => "yes | yes | yes | no | yes | System-wide mount/unmount filter (separate from per-descriptor `WatchVnode`)",
        EVFILT_EXCEPT [any(target_vendor = "apple", target_os = "openbsd", target_os = "dragonfly")] => "yes | no | no | yes | yes | Not exposed: out-of-band data readiness (`NOTE_OOB`); no typed operation reads urgent data",
        EVFILT_MACHPORT [target_vendor = "apple"] => "yes | no | no | no | no | Not exposed: a Mach port is not a descriptor; a route needs a port right ownership contract",
        EVFILT_VM [target_vendor = "apple"] => "yes | no | no | no | no | Not exposed: system memory-pressure notification with no operand or completion owner",
        EVFILT_PROCDESC [target_os = "freebsd"] => "no | yes | no | no | no | Absent: `EVFILT_PROC` serves `WaitChild`",
        EVFILT_LIO [target_os = "freebsd"] => "verified on macOS 27.3 | yes | no | no | no | Evaluated and not used: XNU consumes per-item jobs on `EVFILT_LIO` (losing byte counts); FreeBSD adds head-of-line blocking and partial-admission ambiguity",
        EVFILT_SENDFILE [target_os = "freebsd"] => "no | yes | no | no | no | Refused for `SendZeroCopy` (file-to-socket `sendfile(2)` notification only)",
        EVFILT_EMPTY [any(target_os = "freebsd", target_os = "netbsd")] => "no | yes | yes | no | no | Not exposed: send-buffer drain readiness; `Send` completions already report accepted bytes",
        EVFILT_DEVICE [target_os = "openbsd"] => "no | no | no | yes | no | Device extension requiring an operand contract",
    ];
    let mut rendered = String::from(
        "| Filter | Apple | FreeBSD | NetBSD | OpenBSD | DragonFly | Kind |
|---|---|---|---|---|---|---|
",
    );
    for (index, (name, cells)) in filters.into_iter().enumerate() {
        assert!(!filters[..index].iter().any(|&(listed, _)| listed == name), "{name}");
        writeln!(rendered, "| `{name}` | {cells} |").expect("write");
    }
    assert_eq!(shown("kqueue"), rendered);
}
