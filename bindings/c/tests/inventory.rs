//! Every operation of charon is in `inventory.txt`, with its C function or `-`. Each binding has
//! every C function, or is listed here with the reason.

use charon::backend::BackendMask;
use charon::op::SyscallOpKind;
use charon::quirks::Quirks;

/// A package holds only files below its own directory, so these bindings have a copy.
#[test]
fn every_copy_of_the_header_is_current() {
    let header = include_str!("../include/charon.h");
    for copy in [
        include_str!("../../go/internal/ffi/charon.h"),
        include_str!("../../swift/Sources/CCharon/charon.h"),
        include_str!("../../zig/src/charon.h"),
    ] {
        assert!(copy == header, "copy include/charon.h to the binding");
    }
}

#[test]
fn every_operation_is_listed_and_every_function_exists() {
    let list = include_str!("../inventory.txt");
    let header = include_str!("../include/charon.h");
    let lines = list.lines().filter(|line| !line.starts_with('#'));
    let rows: Vec<_> =
        lines.map(|line| line.split_once(' ').expect("a name and a C name")).collect();
    let listed: Vec<_> = rows.iter().map(|&(name, _)| name.to_owned()).collect();
    let real: Vec<_> = SyscallOpKind::ALL.iter().map(|kind| format!("{kind:?}")).collect();
    assert_eq!(listed, real, "update inventory.txt");
    for (name, function) in rows {
        assert!(function == "-" || header.contains(&format!(" {function}(")), "{name}: {function}");
    }
}

/// The sources of each binding that name its operations. Kotlin adds only a way to wait to Java.
const BINDINGS: &[(&str, &[&str])] = &[
    ("cpp", &[include_str!("../../cpp/include/charon/charon.hpp")]),
    ("csharp", &[include_str!("../../csharp/src/Charon.Interop/Native.cs")]),
    (
        "go",
        &[
            include_str!("../../go/internal/ffi/chains.go"),
            include_str!("../../go/internal/ffi/compute.go"),
            include_str!("../../go/internal/ffi/devices.go"),
            include_str!("../../go/internal/ffi/words.go"),
            include_str!("../../go/internal/ffi/ffi.go"),
            include_str!("../../go/internal/ffi/files.go"),
            include_str!("../../go/internal/ffi/memory.go"),
            include_str!("../../go/internal/ffi/processes.go"),
            include_str!("../../go/internal/ffi/sockets.go"),
        ],
    ),
    (
        "java",
        &[include_str!("../../java/src/main/java/io/github/h3xc4t/charon/internal/Native.java")],
    ),
    (
        "node",
        &[
            include_str!("../../node/src/lib.rs"),
            include_str!("../../node/lib/compute.ts"),
            include_str!("../../node/lib/files.ts"),
            include_str!("../../node/lib/index.ts"),
            include_str!("../../node/lib/memory.ts"),
            include_str!("../../node/lib/processes.ts"),
            include_str!("../../node/lib/sockets.ts"),
        ],
    ),
    (
        "python",
        &[
            include_str!("../../python/src/lib.rs"),
            include_str!("../../python/charon/_compute.py"),
            include_str!("../../python/charon/_engine.py"),
            include_str!("../../python/charon/_files.py"),
            include_str!("../../python/charon/_memory.py"),
            include_str!("../../python/charon/_processes.py"),
            include_str!("../../python/charon/_signals.py"),
            include_str!("../../python/charon/_sockets.py"),
        ],
    ),
    (
        "ruby",
        &[
            include_str!("../../ruby/src/lib.rs"),
            include_str!("../../ruby/lib/charon/compute.rb"),
            include_str!("../../ruby/lib/charon/devices.rb"),
            include_str!("../../ruby/lib/charon/words.rb"),
            include_str!("../../ruby/lib/charon/file.rb"),
            include_str!("../../ruby/lib/charon/memory.rb"),
            include_str!("../../ruby/lib/charon/paths.rb"),
            include_str!("../../ruby/lib/charon/process.rb"),
            include_str!("../../ruby/lib/charon/socket.rb"),
        ],
    ),
    (
        "swift",
        &[
            include_str!("../../swift/Sources/Charon/Compute.swift"),
            include_str!("../../swift/Sources/Charon/Native.swift"),
        ],
    ),
    ("zig", &[include_str!("../../zig/src/charon.zig"), include_str!("../../zig/src/native.zig")]),
];

/// Why a language has no signal waits: every thread must block the signals.
const RUNTIME: &str = "its runtime starts threads before the program, and takes signals itself";

/// What a binding leaves out: its name, the C function, and the reason.
const LEFT_OUT: &[(&str, &str, &str)] = &[
    ("csharp", "charon_wait_signal", RUNTIME),
    ("csharp", "charon_offload", "`Task.Run` does the same"),
    ("csharp", "charon_scoped_offload", "`Task.Run` does the same"),
    ("go", "charon_wait_signal", RUNTIME),
    ("go", "charon_offload", "a `go` statement does the same"),
    ("go", "charon_scoped_offload", "a `go` statement does the same"),
    ("java", "charon_wait_signal", RUNTIME),
    ("java", "charon_offload", "an executor does the same"),
    ("java", "charon_scoped_offload", "an executor does the same"),
    ("node", "charon_wait_signal", RUNTIME),
    ("node", "charon_offload", "JavaScript runs only on the threads of Node"),
    ("node", "charon_scoped_offload", "JavaScript runs only on the threads of Node"),
    ("python", "charon_offload", "`asyncio.to_thread` and `ThreadPoolExecutor` do the same"),
    ("python", "charon_scoped_offload", "`asyncio.to_thread` and `ThreadPoolExecutor` do the same"),
    ("ruby", "charon_wait_signal", RUNTIME),
    ("ruby", "charon_offload", "Ruby runs only on threads that its VM made"),
    ("ruby", "charon_scoped_offload", "Ruby runs only on threads that its VM made"),
    ("swift", "charon_offload", "tasks and threads do the same"),
    ("swift", "charon_scoped_offload", "tasks and threads do the same"),
    ("zig", "charon_offload", "`io.concurrent` does the same"),
    ("zig", "charon_scoped_offload", "`io.concurrent` does the same"),
];

/// Whether a source has the word, and not only as a part of a longer name.
fn has_word(source: &str, word: &str) -> bool {
    source.match_indices(word).any(|(at, _)| {
        let rest = source.get(at.saturating_add(word.len())..).unwrap_or_default();
        !rest.starts_with(|next: char| next == '_' || next.is_ascii_alphanumeric())
    })
}

/// Bindings call the C function, give its name to the shared decoder, or have a native method.
#[test]
fn every_binding_has_every_function_or_a_reason() {
    let list = include_str!("../inventory.txt");
    let functions = list.lines().filter_map(|line| line.split_once(" charon_"));
    // Second functions for an operation.
    let more = ["send_message", "receive_transmit_report", "scoped_offload"].map(|name| ("", name));
    for (_, name) in functions.chain(more) {
        let function = format!("charon_{name}");
        for (binding, sources) in BINDINGS {
            let forms = [format!("\"{name}\""), format!("'{name}'"), format!("fn {name}_file(")];
            let method = [format!("fn {name}("), format!("fn {name}<")];
            let found = sources.iter().any(|source| {
                has_word(source, &function)
                    || forms.iter().chain(&method).any(|form| source.contains(form))
            });
            let left_out =
                LEFT_OUT.iter().any(|&(of, what, _)| (of, what) == (*binding, &function));
            assert!(found != left_out, "{binding}: {function}: found {found}, left out {left_out}");
        }
    }
}

/// A binding, its source, and its way to write a name.
type Names = (&'static str, &'static str, fn(&str) -> String);

/// Where each binding names the quirks and the backends, and how it writes `DNS_MAY_BLOCK`.
const SETTINGS: &[Names] = &[
    ("cpp", include_str!("../../cpp/include/charon/charon.hpp"), str::to_lowercase),
    ("csharp", include_str!("../../csharp/src/Charon/EngineOptions.cs"), pascal),
    ("go", include_str!("../../go/config.go"), go),
    (
        "java",
        concat!(
            include_str!("../../java/src/main/java/io/github/h3xc4t/charon/Quirk.java"),
            include_str!("../../java/src/main/java/io/github/h3xc4t/charon/Backend.java")
        ),
        str::to_owned,
    ),
    ("node", include_str!("../../node/lib/settings.ts"), camel),
    ("python", include_str!("../../python/charon/_settings.py"), str::to_lowercase),
    ("ruby", include_str!("../../ruby/sig/charon.rbs"), str::to_lowercase),
    ("swift", include_str!("../../swift/Sources/Charon/Config.swift"), camel),
    ("zig", include_str!("../../zig/src/charon.zig"), str::to_lowercase),
];

fn pascal(name: &str) -> String {
    let words = name.split('_').map(|word| {
        let (first, rest) = word.split_at(1);
        format!("{first}{}", rest.to_lowercase())
    });
    words.collect()
}

/// Go keeps the letters of an abbreviation in one case.
fn go(name: &str) -> String {
    let initials = ["Dns", "Cpu", "Ttl", "Icmp", "Tcp"];
    let name = pascal(name).replace("Ipv6", "IPv6");
    initials.iter().fold(name, |name, word| name.replace(word, &word.to_uppercase()))
}

fn camel(name: &str) -> String {
    let (first, rest) = name.split_once('_').unwrap_or((name, ""));
    first.to_lowercase() + &if rest.is_empty() { String::new() } else { pascal(rest) }
}

/// Bindings with numbers of their own list the names in the order of the bits.
#[test]
fn every_quirk_and_backend_is_in_every_binding() {
    let header = include_str!("../include/charon.h");
    let quirks = Quirks::all().iter_names().map(|(name, one)| ("QUIRK", name, one.bits()));
    let backends = BackendMask::all().iter_names().map(|(name, one)| ("BACKEND", name, one.bits()));
    let mut after: Vec<_> = SETTINGS.iter().map(|_| ("", 0)).collect();
    for (kind, name, bits) in quirks.chain(backends) {
        let define = format!("#define CHARON_{kind}_{name} (1 << {})\n", bits.trailing_zeros());
        assert!(header.contains(&define), "{define}");
        for ((binding, source, spell), last) in SETTINGS.iter().zip(&mut after) {
            let name = spell(name);
            let from = if last.0 == kind || *binding == "java" { last.1 } else { 0 };
            let rest = source.get(from..).unwrap_or_default();
            // Comments name some too, so look for the forms of a declaration.
            let forms =
                ["(1 <<", " =", ": bool", "\"", ",", ";", "\n", " |", " Quirks", " Backends"];
            let mut places = rest.match_indices(&name);
            let place = places.find(|(at, found)| {
                let tail = rest.get(at.saturating_add(found.len())..).unwrap_or_default();
                forms.iter().any(|form| tail.starts_with(form)) || tail.starts_with("_ =")
            });
            let (at, _) = place.unwrap_or_else(|| panic!("{binding}: {name} after {last:?}"));
            *last = (kind, from.saturating_add(at));
        }
    }
}

/// Why the options of some socket families are missing.
const FAMILY: &str = "the C API has no such sockets, and takes none from the program";

/// The socket options of charon that the C API leaves out, with the reason.
const NO_OPTION: &[(&str, &str)] = &[
    ("Netlink", FAMILY),
    ("Tipc", FAMILY),
    ("Packet", FAMILY),
    ("CanRaw", FAMILY),
    ("IsoTp", FAMILY),
    ("J1939", FAMILY),
    ("Wpan", FAMILY),
    ("Bluetooth", FAMILY),
    ("L2cap", FAMILY),
    ("HyperV", FAMILY),
];

#[test]
fn every_socket_option_is_in_the_c_api_or_has_a_reason() {
    let options = include_str!("../../../src/options.rs");
    let source = include_str!("../src/ffi/sockets.rs");
    let kinds = ["Socket", "Unix", "Windows", "Linux", "Vsock", "FreeBsd", "Apple"];
    for kind in kinds {
        let start = format!("pub enum {kind}Option {{\n");
        let (before, body) = options.split_once(&start).expect("the enum");
        let indent = before.rsplit('\n').next().expect("a line");
        let (body, _) = body.split_once(&format!("\n{indent}}}")).expect("its end");
        let mut count = 0_usize;
        for line in body.lines().map(str::trim) {
            let Some((name, _)) = line.split_once('(') else { continue };
            if !name.chars().all(char::is_alphanumeric) {
                continue;
            }
            count = count.saturating_add(1);
            let left_out = NO_OPTION.iter().any(|&(option, _)| option == name);
            let found = source.contains(&format!("{kind}Option::{name}("));
            assert!(found != left_out, "{kind}Option::{name}: found {found}, left out {left_out}");
        }
        assert!(count > 1, "{kind}");
    }
}

/// Where each binding numbers the socket options, how it writes `NO_DELAY`, and what is between the
/// name and the number.
const OPTIONS: &[(Names, &str)] = &[
    (("csharp", include_str!("../../csharp/src/Charon/CharonSocket.cs"), pascal), " = "),
    (("go", include_str!("../../go/messages.go"), go), " StreamOption = "),
    (
        (
            "java",
            include_str!("../../java/src/main/java/io/github/h3xc4t/charon/StreamOption.java"),
            str::to_owned,
        ),
        "(",
    ),
    (("node", include_str!("../../node/lib/sockets.ts"), camel), ": "),
    (("python", include_str!("../../python/charon/_sockets.py"), spaced), "\": "),
    (("ruby", include_str!("../../ruby/lib/charon/numbers.rb"), str::to_lowercase), ": "),
    (("swift", include_str!("../../swift/Sources/Charon/Sockets.swift"), camel), " = "),
    (("zig", include_str!("../../zig/src/charon.zig"), str::to_lowercase), " = "),
];

fn spaced(name: &str) -> String {
    name.to_lowercase().replace('_', " ")
}

/// C++ uses the constants of the header.
#[test]
fn every_socket_option_has_its_number_in_every_binding() {
    let header = include_str!("../include/charon.h");
    let options: Vec<_> = header
        .lines()
        .filter_map(|line| line.strip_prefix("#define CHARON_OPTION_")?.split_once(' '))
        .collect();
    assert!(options.len() > 30);
    for (name, number) in options {
        let constant = format!("= CHARON_OPTION_{name},");
        assert!(include_str!("../../cpp/include/charon/charon.hpp").contains(&constant), "{name}");
        for ((binding, source, spell), between) in OPTIONS {
            let name = match (*binding, name) {
                ("csharp", "TTL") => "TimeToLive".to_owned(),
                _ => spell(name),
            };
            let entry = format!("{name}{between}{number}");
            let ends = |at: usize| {
                let rest = source.get(at.saturating_add(entry.len())..).unwrap_or_default();
                !rest.starts_with(|next: char| next.is_ascii_digit())
            };
            let found = source.match_indices(&entry).any(|(at, _)| ends(at));
            assert!(found, "{binding}: {entry}");
        }
    }
}

/// `ErrorKind` is not exhaustive, so the compiler does not report a kind without a number.
#[expect(unsafe_code, reason = "reads the C strings that the library returns")]
#[test]
fn every_error_kind_has_a_name_and_a_number() {
    let source = include_str!("../../../src/error.rs");
    let (_, body) = source.split_once("pub enum ErrorKind {").expect("the enum");
    let (body, _) = body.split_once("\n}").expect("its end");
    let kinds: Vec<_> = body
        .lines()
        .filter_map(|line| line.trim().strip_suffix(','))
        .filter(|name| name.chars().all(char::is_alphanumeric))
        .collect();
    assert!(kinds.len() > 20);
    let count = u32::try_from(kinds.len()).expect("few kinds");
    let mut named: Vec<_> = (1..=count)
        .map(|kind| {
            // SAFETY: the function returns a constant string that ends with a zero byte.
            unsafe { core::ffi::CStr::from_ptr(charon_c::ffi::charon_error_name(kind)) }
                .to_str()
                .expect("ASCII")
        })
        .collect();
    let mut kinds = kinds;
    kinds.sort_unstable();
    named.sort_unstable();
    assert_eq!(named, kinds, "update the error table in src/ffi.rs");
}

const FLAGS: &str = "each flag has its own row";

/// The field or flag of a new socket in Rust, and its constant or why there is none. The steering
/// programs of `steering` have none, because the C API has no BPF programs.
const SETUPS: &[(&str, &str, &str)] = &[
    ("SocketFlags", "NODELAY", "CHARON_OPTION_NO_DELAY"),
    ("SocketFlags", "KEEPALIVE", "CHARON_OPTION_KEEP_ALIVE"),
    ("SocketFlags", "BROADCAST", "CHARON_SOCKET_BROADCAST"),
    ("SocketFlags", "TCP_FASTOPEN", "CHARON_OPTION_FAST_OPEN"),
    ("SocketFlags", "UDP_GRO", "CHARON_OPTION_COALESCE"),
    ("SocketFlags", "RECV_HOP_LIMIT", "CHARON_OPTION_REPORT_HOP_LIMIT"),
    ("SocketFlags", "RECV_TRAFFIC_CLASS", "CHARON_OPTION_REPORT_TRAFFIC_CLASS"),
    ("SocketFlags", "RX_TIMESTAMP", "CHARON_OPTION_REPORT_TIMESTAMP"),
    ("CommonSocketSetup", "flags", FLAGS),
    ("CommonSocketSetup", "reuse", "CHARON_SOCKET_REUSE_ADDRESS"),
    ("CommonSocketSetup", "ipv6_v6only", "CHARON_SOCKET_IPV6_ONLY"),
    ("CommonSocketSetup", "recv_buffer", "CHARON_OPTION_RECEIVE_BUFFER"),
    ("CommonSocketSetup", "send_buffer", "CHARON_OPTION_SEND_BUFFER"),
    ("CommonSocketSetup", "linger", "CHARON_OPTION_LINGER"),
    ("CommonSocketSetup", "keepalive", "CHARON_OPTION_KEEP_ALIVE_IDLE"),
    ("CommonSocketSetup", "ttl", "CHARON_OPTION_TTL"),
    ("CommonSocketSetup", "hop_limit", "CHARON_OPTION_HOP_LIMIT"),
    ("CommonSocketSetup", "tos", "CHARON_OPTION_TYPE_OF_SERVICE"),
    ("CommonSocketSetup", "traffic_class", "CHARON_OPTION_TRAFFIC_CLASS"),
    ("CommonSocketSetup", "multicast_loop_v4", "CHARON_OPTION_MULTICAST_LOOP"),
    ("CommonSocketSetup", "multicast_loop_v6", "CHARON_OPTION_MULTICAST_LOOP_IPV6"),
    ("CommonSocketSetup", "multicast_ttl_v4", "CHARON_OPTION_MULTICAST_TTL"),
    ("CommonSocketSetup", "multicast_hops_v6", "CHARON_OPTION_MULTICAST_HOPS"),
    ("CommonSocketSetup", "multicast_if_v4", "CHARON_OPTION_MULTICAST_INTERFACE"),
    ("CommonSocketSetup", "multicast_if_v6", "CHARON_OPTION_MULTICAST_INTERFACE_IPV6"),
    ("CommonSocketSetup", "multicast_join", "CHARON_NAME_MULTICAST_GROUP"),
    ("CommonSocketSetup", "udp_gso_size", "CHARON_OPTION_SEGMENT_SIZE"),
    ("UnixFlags", "FREEBIND", "CHARON_OPTION_FREE_BIND"),
    ("UnixFlags", "TRANSPARENT", "CHARON_OPTION_TRANSPARENT"),
    ("UnixFlags", "PKTINFO", "CHARON_OPTION_REPORT_DESTINATION"),
    ("UnixSocketSetup", "flags", FLAGS),
    ("UnixSocketSetup", "defer_accept", "CHARON_OPTION_DEFER_ACCEPT"),
    ("UnixSocketSetup", "congestion", "CHARON_NAME_CONGESTION"),
    ("UnixSocketSetup", "notsent_lowat", "CHARON_OPTION_NOT_SENT_LOW"),
    ("UnixSocketSetup", "rcvlowat", "CHARON_OPTION_RECEIVE_LOW"),
    ("UnixSocketSetup", "maxseg", "CHARON_OPTION_MAX_SEGMENT"),
    ("WindowsFlags", "FAIL_CONNECT_ON_ICMP_ERROR", "CHARON_OPTION_FAIL_ON_ICMP_ERROR"),
    ("WindowsFlags", "RANDOMIZE_PORT", "CHARON_OPTION_RANDOM_PORT"),
    ("WindowsFlags", "REUSE_UNICASTPORT", "CHARON_OPTION_REUSE_UNICAST_PORT"),
    ("WindowsFlags", "PORT_SCALABILITY", "CHARON_OPTION_PORT_SCALABILITY"),
    ("WindowsSocketSetup", "flags", FLAGS),
    ("WindowsSocketSetup", "tcp_timestamps", "CHARON_OPTION_TCP_TIMESTAMPS"),
    ("WindowsSocketSetup", "ack_frequency", "CHARON_OPTION_ACK_FREQUENCY"),
    ("WindowsSocketSetup", "cpu_affinity", "CHARON_OPTION_PROCESSOR"),
    ("WindowsSocketSetup", "keepalive_vals", "CHARON_OPTION_KEEP_ALIVE_TIMES"),
    ("LinuxFlags", "PREFER_BUSY_POLL", "CHARON_OPTION_PREFER_BUSY_POLL"),
    ("LinuxFlags", "THIN_LINEAR_TIMEOUTS", "CHARON_OPTION_THIN_LINEAR_TIMEOUTS"),
    ("LinuxFlags", "TX_TIMESTAMP", "CHARON_OPTION_TRANSMIT_REPORTS"),
    ("LinuxSocketSetup", "flags", FLAGS),
    ("LinuxSocketSetup", "steering", "CHARON_OPTION_INCOMING_CPU"),
    ("LinuxSocketSetup", "busy_poll", "CHARON_OPTION_BUSY_POLL"),
    ("LinuxSocketSetup", "busy_poll_budget", "CHARON_OPTION_BUSY_POLL_BUDGET"),
    ("LinuxSocketSetup", "max_pacing_rate", "CHARON_OPTION_MAX_PACING_RATE"),
    ("LinuxSocketSetup", "txtime", "CHARON_OPTION_TRANSMIT_CLOCK"),
    ("LinuxSocketSetup", "mark", "CHARON_OPTION_MARK"),
    ("LinuxSocketSetup", "priority", "CHARON_OPTION_PRIORITY"),
    ("LinuxSocketSetup", "bind_to_device", "CHARON_NAME_DEVICE"),
    ("LinuxSocketSetup", "quickack", "CHARON_OPTION_QUICK_ACK"),
    ("LinuxSocketSetup", "user_timeout", "CHARON_OPTION_USER_TIMEOUT"),
    ("LinuxSocketSetup", "cork", "CHARON_OPTION_CORK"),
    ("FreeBsdSocketSetup", "function_block", "CHARON_NAME_TCP_STACK"),
    ("FreeBsdSocketSetup", "fib", "CHARON_OPTION_ROUTING_TABLE"),
    ("FreeBsdSocketSetup", "user_cookie", "CHARON_OPTION_USER_COOKIE"),
    ("AppleFlags", "RANDOMPORT", "CHARON_OPTION_RANDOM_PORT"),
    ("AppleFlags", "REUSESHAREUID", "CHARON_OPTION_SHARE_WITH_USER"),
    ("AppleSocketSetup", "flags", FLAGS),
    ("AppleSocketSetup", "bound_if", "CHARON_OPTION_BOUND_INTERFACE"),
    ("AppleSocketSetup", "nopush", "CHARON_OPTION_NO_PUSH"),
];

/// The names between the braces of a structure in `src/options.rs`.
fn members(source: &str, structure: &str) -> Vec<String> {
    let (_, rest) = source.split_once(&format!("pub struct {structure}")).expect("a structure");
    let (_, rest) = rest.split_once('{').expect("its start");
    let (inside, _) = rest.split_once('}').expect("its end");
    let lines = inside.lines().map(str::trim);
    let names = lines.filter_map(|line| {
        let flag = line.strip_prefix("const ").and_then(|rest| rest.split_once(" ="));
        let field = line.strip_prefix("pub ").and_then(|rest| rest.split_once(':'));
        flag.or(field).map(|(name, _)| name.to_owned())
    });
    names.collect()
}

#[test]
fn every_setup_of_a_socket_has_its_option_or_a_reason() {
    let source = include_str!("../../../src/options.rs");
    let header = include_str!("../include/charon.h");
    let mut structures: Vec<_> = SETUPS.iter().map(|&(structure, ..)| structure).collect();
    structures.dedup();
    for structure in structures {
        let rows = SETUPS.iter().filter(|&&(of, ..)| of == structure);
        let listed: Vec<_> = rows.map(|&(_, name, _)| name.to_owned()).collect();
        assert_eq!(listed, members(source, structure), "{structure}");
    }
    for (structure, name, constant) in SETUPS {
        let defined = header.contains(&format!("#define {constant} "));
        assert!(defined || *constant == FLAGS, "{structure}::{name}: {constant}");
    }
    let systems = source.split("pub struct ").filter_map(|rest| rest.split_once("SocketSetup"));
    for (system, _) in systems.filter(|(system, _)| system.chars().all(char::is_alphanumeric)) {
        let structure = format!("{system}SocketSetup");
        let listed = SETUPS.iter().any(|&(of, ..)| of == structure);
        let whole = system.is_empty() || members(source, &structure).is_empty();
        assert!(listed || whole, "{structure} is new: add it to SETUPS");
    }
}

/// The settings that an accepted or a connecting socket takes in Rust, where the C API sets the
/// options of a new or an open socket instead. So each needs its row in `SETUPS`.
#[test]
fn every_setup_of_a_connection_is_one_of_a_socket() {
    let source = include_str!("../../../src/options.rs");
    let structures = source.split("pub struct ").filter_map(|rest| rest.split_once(" {"));
    let ends = ["AcceptSetup", "ConnectSetup", "AcceptFlags: u32", "ConnectFlags: u32"];
    let mut found = 0;
    for (structure, _) in structures.filter(|(name, _)| ends.iter().any(|end| name.ends_with(end)))
    {
        if ["AcceptSetup", "ConnectSetup"].contains(&structure) {
            continue; // They only hold the others.
        }
        for name in members(source, structure) {
            // Each datagram has its own size of the segments: `charon_send_details`.
            let known = name == "udp_gso_size" || SETUPS.iter().any(|&(_, of, _)| of == name);
            assert!(known, "{structure}::{name}");
            found += 1;
        }
    }
    assert!(found > 40, "only {found}");
}

/// The setting of an engine in Rust, and that of `charon_config` or why there is none.
const CONFIG: &[(&str, &str)] = &[
    ("capacity", "capacity"),
    ("ring_entries", "ring_entries"),
    ("workers", "workers"),
    ("local_workers", "no effect without a shared pool, which the library does not have"),
    ("elastic_workers", "elastic_workers"),
    ("elastic_idle", "elastic_idle_ms"),
    ("backends", "backends"),
    ("registered_files", "the library sets it from the capacity"),
    ("registered_buffers", "the C API has no registered buffers"),
    ("registered_reservations", "charon_reserve() has its own limit"),
    ("graphs", "charon_chain_submit() is the only graph, and has its own limit"),
    ("handoff_buffers", "the default serves transfers, and there are no graphs"),
    ("handoff_buffer_size", "as above"),
    ("quirks", "quirks"),
    ("release_grace", "release_grace_ms"),
    ("stream_buffers", "stream_buffers"),
    ("stream_buffer_size", "stream_buffer_size"),
    ("stream_cq_reserve", "the default suits the credit of the streams"),
    ("repeaters", "the C API has no repeated graphs"),
    ("rio_queue_depth", "the C API does not register sockets for Registered I/O"),
];

#[test]
fn every_setting_of_an_engine_is_in_the_c_api_or_has_a_reason() {
    let listed: Vec<_> = CONFIG.iter().map(|&(name, _)| name.to_owned()).collect();
    assert_eq!(listed, members(include_str!("../../../src/engine.rs"), "Config "));
    let source = include_str!("../src/ffi.rs");
    let fields = members(source, "charon_config ");
    for (name, field) in CONFIG {
        let reason = field.contains(' ');
        assert!(reason || fields.iter().any(|of| of == field), "{name}: {field}");
    }
}

/// How to open a file in Rust, and its flag. The first of each kind is the default.
const OPEN: &[(&str, &str, &str)] = &[
    ("CacheMode", "Cached", ""),
    ("CacheMode", "Direct", "CHARON_OPEN_DIRECT"),
    ("AccessPattern", "Unspecified", ""),
    ("AccessPattern", "Sequential", "CHARON_OPEN_SEQUENTIAL"),
    ("AccessPattern", "Random", "CHARON_OPEN_RANDOM"),
    ("OpenResolve", "NO_XDEV", "CHARON_OPEN_SAME_FILE_SYSTEM"),
    ("OpenResolve", "NO_MAGICLINKS", "CHARON_OPEN_NO_MAGIC_LINKS"),
    ("OpenResolve", "NO_SYMLINKS", "CHARON_OPEN_NO_SYMLINKS"),
    ("OpenResolve", "BENEATH", "CHARON_OPEN_BENEATH"),
    ("OpenResolve", "IN_ROOT", "CHARON_OPEN_IN_ROOT"),
];

#[test]
fn every_way_to_open_a_file_has_its_flag() {
    let source = include_str!("../../../src/options.rs");
    let header = include_str!("../include/charon.h");
    let of = |kind| OPEN.iter().filter(move |&&(of, ..)| of == kind).map(|&(_, name, _)| name);
    assert_eq!(members(source, "OpenSetup"), ["cache", "resolve", "pattern"]);
    assert!(of("OpenResolve").eq(members(source, "OpenResolve")));
    for kind in ["CacheMode", "AccessPattern"] {
        let (_, rest) = source.split_once(&format!("pub enum {kind} {{")).expect("an enum");
        let (inside, _) = rest.split_once("\n}").expect("its end");
        let lines = inside.lines().filter_map(|line| line.trim().strip_suffix(','));
        let names = lines.filter(|line| line.chars().all(char::is_alphanumeric));
        assert!(of(kind).eq(names), "{kind}");
    }
    for (kind, name, flag) in OPEN {
        let defined = flag.is_empty() || header.contains(&format!("#define {flag} "));
        assert!(defined, "{kind}::{name}: {flag}");
    }
}
