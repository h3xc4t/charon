//! Every operation of charon is in `inventory.txt`, with its C function or `-`. Each binding has
//! every C function, or is listed here with the reason.

use charon::backend::BackendMask;
use charon::op::SyscallOpKind;
use charon::quirks::Quirks;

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
    ("go", "charon_wait_signal", RUNTIME),
    ("go", "charon_offload", "a `go` statement does the same"),
    ("java", "charon_wait_signal", RUNTIME),
    ("java", "charon_offload", "an executor does the same"),
    ("node", "charon_wait_signal", RUNTIME),
    ("node", "charon_offload", "JavaScript runs only on the threads of Node"),
    ("python", "charon_offload", "`asyncio.to_thread` and `ThreadPoolExecutor` do the same"),
    ("ruby", "charon_wait_signal", RUNTIME),
    ("ruby", "charon_offload", "Ruby runs only on threads that its VM made"),
    ("swift", "charon_offload", "tasks and threads do the same"),
    ("zig", "charon_offload", "`io.concurrent` does the same"),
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
    for (_, name) in functions {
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
    pascal(name).replace("Dns", "DNS").replace("Cpu", "CPU")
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
    (("go", include_str!("../../go/messages.go"), pascal), " StreamOption = "),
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
                ("go", "TTL") => "TTL".to_owned(),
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
