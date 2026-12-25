//! Compiles the C and the C++ client against the headers and the shared library, and runs them.
//!
//! The C++ interface is only a header, so its test is here, beside the library it needs.
//! `CC` and `CXX` choose the compilers.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const PACKAGE: &str = env!("CARGO_MANIFEST_DIR");

fn run(command: &mut Command) -> Output {
    let output = command.output().unwrap_or_else(|error| panic!("{command:?}: {error}"));
    assert!(
        output.status.success(),
        "{command:?}: {}\n{}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn compiler(plus: bool, scratch: &Path) -> cc::Tool {
    let version = run(Command::new("rustc").arg("-vV"));
    let version = String::from_utf8(version.stdout).expect("text");
    let host = version.lines().find_map(|line| line.strip_prefix("host: ")).expect("a host");
    let mut build = cc::Build::new();
    build.cpp(plus).target(host).host(host).opt_level(2).out_dir(scratch);
    build.cargo_metadata(false).warnings(true).get_compiler()
}

/// The directory of the shared library, which `cargo test` alone does not put there.
fn library(scratch: &Path) -> PathBuf {
    static BUILT: std::sync::Once = std::sync::Once::new();
    BUILT.call_once(|| {
        run(Command::new(env!("CARGO")).arg("build").current_dir(PACKAGE));
    });
    scratch.parent().expect("the target directory").join("debug")
}

/// Compile one client in each standard, and run it. Its warnings are errors.
fn check(plus: bool, source: &str, standards: &[&str]) {
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let library = library(scratch);
    let tool = compiler(plus, scratch);
    let flags = Path::new(source).parent().expect("a directory");
    for standard in standards {
        let kind = Path::new(source).file_stem().expect("a name").display();
        let name = format!("{kind}-{}", standard.replace([':', '+'], "p"));
        let program = scratch.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
        let mut compile = tool.to_command();
        compile.current_dir(PACKAGE).arg(source).args(["-Iinclude", "-I../cpp/include"]);
        if tool.is_like_msvc() {
            compile.args(["/W4", "/WX", "/utf-8", "/EHsc"]).arg(format!("/std:{standard}"));
            compile.arg(format!("/Fo{}", program.with_extension("obj").display()));
            compile.arg(format!("/Fe{}", program.display()));
            compile.arg(library.join("charon_c.dll.lib"));
        } else {
            let list = if tool.is_like_clang() { "clang.flags" } else { "gcc.flags" };
            compile.arg(format!("-std={standard}")).arg("-o").arg(&program);
            compile.arg(format!("@{}", flags.join(list).display()));
            compile.arg("-L").arg(&library).arg("-lcharon_c");
            compile.arg(format!("-Wl,-rpath,{}", library.display()));
        }
        run(&mut compile);
        let mut client = Command::new(&program);
        if source.contains("vectors") {
            let list = std::fs::File::open(Path::new(PACKAGE).join("tests/vectors.txt"));
            client.stdin(list.expect("the vectors"));
        } else {
            client.arg(scratch.join(format!("file-{name}")));
        }
        if cfg!(windows) {
            // Windows looks for the library beside the program or on the path.
            let path = std::env::var_os("PATH").unwrap_or_default();
            let paths = core::iter::once(library.clone()).chain(std::env::split_paths(&path));
            client.env("PATH", std::env::join_paths(paths).expect("a path"));
        }
        run(&mut client);
    }
}

#[test]
fn a_c_program_can_use_every_function() {
    // Microsoft's compiler has no C23.
    let standards: &[&str] =
        if cfg!(target_env = "msvc") { &["c11", "c17"] } else { &["c11", "c17", "c23"] };
    check(false, "tests/client.c", standards);
}

#[test]
fn computations_give_the_results_of_other_implementations() {
    check(false, "tests/vectors.c", &["c17"]);
    let standard = if cfg!(target_env = "msvc") { "c++latest" } else { "c++23" };
    check(true, "../cpp/tests/vectors.cpp", &[standard]);
}

#[test]
fn a_cpp_program_can_use_the_blocking_engine_and_coroutines() {
    let standards: &[&str] =
        if cfg!(target_env = "msvc") { &["c++latest"] } else { &["c++23", "c++26"] };
    check(true, "../cpp/tests/client.cpp", standards);
}

#[test]
fn the_header_is_valid_cpp() {
    let scratch = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let source = scratch.join("header.cpp");
    std::fs::write(&source, "#include \"charon.h\"\nint main() { return 0; }\n").expect("written");
    let tool = compiler(true, scratch);
    let mut compile = tool.to_command();
    compile.current_dir(PACKAGE);
    if tool.is_like_msvc() {
        compile.args(["/W4", "/WX", "/utf-8", "/EHsc", "/std:c++17", "/Iinclude", "/Zs"]);
    } else {
        compile.args(["-std=c++17", "-Werror", "-Wall", "-Wextra", "-Wpedantic"]);
        compile.args(["-Iinclude", "-fsyntax-only"]);
    }
    run(compile.arg(&source));
}

/// Without cbindgen this checks nothing and says so.
#[test]
#[expect(clippy::print_stdout, reason = "tells that nothing was checked")]
fn the_header_matches_the_source() {
    let mut check = Command::new("cbindgen");
    check.current_dir(PACKAGE).args(["--quiet", "--config", "cbindgen.toml", "--verify"]);
    check.args(["--output", "include/charon.h"]);
    if let Err(error) = check.output() {
        println!("not checked: cbindgen: {error}");
        return;
    }
    run(&mut check);
}
