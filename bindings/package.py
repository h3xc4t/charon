#!/usr/bin/env python3
"""Build the packages of the bindings and try each one outside the repository.

    package.py natives           build the native libraries of this system
    package.py pack NAME...      build packages into target/packages
    package.py try NAME...       install each in an empty directory, and run a program with it
    package.py guide NAME...     do what docs/quickstart/NAME.md says, in an empty directory

The names are c, csharp, go, java, node, python, ruby, swift and zig, by default all but csharp. `java`
has Kotlin too. A package holds the libraries of each system in target/natives, so a release needs
those of the other systems there first. Nothing here uploads anything.

A guide can have any name of docs/quickstart. By default it is each one but csharp.
"""

import hashlib
import os
import pathlib
import platform
import re
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
NATIVES = HERE / "target/natives"
PACKAGES = HERE / "target/packages"
VERSION = "0.1.2"
GEM_VERSION = "0.1.3"  # may be ahead, see docs/releasing.md
SYSTEM = {"Windows": "win32", "SunOS": "illumos"}.get(platform.system(), platform.system().lower())
MACHINE = {"aarch64": "arm64", "amd64": "x64", "i86pc": "x64", "x86_64": "x64"}.get(
    platform.machine().lower(), platform.machine().lower()
)
if SYSTEM == "linux" and platform.libc_ver()[0] != "glibc":
    SYSTEM = "linux-musl"
HOST = f"{SYSTEM}-{MACHINE}"
# The systems with packages for the languages. Others get only the C library.
LANGUAGES = SYSTEM in {"darwin", "linux", "linux-musl", "win32"}
RIDS = {"darwin": "osx", "win32": "win"}
LICENSES = ("LICENSE-APACHE", "LICENSE-MIT")
GROUP = "io.github.h3xc4t"
COROUTINES = "1.11.0"
JSPECIFY = "1.0.1"
RELEASE = f"https://github.com/h3xc4t/charon/releases/download/v{VERSION}/"
MAVEN = "https://repo1.maven.org/maven2/io/github/h3xc4t/"
# What `guide` takes from here instead, unless PUBLISHED is set.
LOCAL = {
    RELEASE: f"{PACKAGES.as_uri()}/",
    "cargo add charon-io\n": 'cargo add charon-io --path "$CHARON"\n',
    f"go get github.com/h3xc4t/charon/bindings/go@v{VERSION}\n": (
        f"go mod edit -require github.com/h3xc4t/charon/bindings/go@v{VERSION}"
        ' -replace github.com/h3xc4t/charon/bindings/go="$CHARON/bindings/go"\n'
    ),
    f'url: "https://github.com/h3xc4t/charon", from: "{VERSION}"': f'name: "charon", path: "{ROOT}"',
    "pip install charon-io\n": f'pip install "{PACKAGES}"/charon_io-*.whl\n',
    "npm install charon-io\n": f'npm install --ignore-scripts "{PACKAGES}/charon-io-{VERSION}.tgz"\n',
    "gem install charon-io\n": f'gem install "{PACKAGES}/charon-io-{GEM_VERSION}.gem"\n',
    "dotnet add package Charon.IO\n": (
        f'dotnet nuget add source "{PACKAGES}" --name charon\n'
        f"dotnet add package Charon.IO --version {VERSION}\n"
    ),
} | {
    f"curl -fsSO {MAVEN}{name}/{VERSION}/{name}-{VERSION}.jar\n": (
        f'unzip -qj "{PACKAGES}/charon-maven-{VERSION}.zip" "*/{name}-{VERSION}.jar"\n'
    )
    for name in ("charon", "charon-kotlin")
}


def run(*command: object, cwd: pathlib.Path = HERE, **variables: str) -> str:
    print("+", *(str(part)[:80] for part in command[:6]), flush=True)
    program = shutil.which(str(command[0])) or str(command[0])
    done = subprocess.run(
        [program, *map(str, command[1:])],
        check=False, cwd=cwd, env=os.environ | variables, stdout=subprocess.PIPE, text=True,
    )  # fmt: skip
    if done.returncode != 0:
        sys.exit(f"{done.stdout}\n{command[0]} failed with {done.returncode}")
    return done.stdout


def fresh(path: pathlib.Path) -> pathlib.Path:
    shutil.rmtree(path, ignore_errors=True)
    path.mkdir(parents=True)
    return path


def library(directory: pathlib.Path) -> pathlib.Path:
    names = ("libcharon_c.dylib", "libcharon_c.so", "charon_c.dll")
    return next(directory / name for name in names if (directory / name).exists())


def systems() -> list[pathlib.Path]:
    found = sorted(path for path in NATIVES.iterdir() if path.is_dir())
    print("systems:", *(path.name for path in found))
    return found


def flags() -> dict[str, str]:
    """What the libraries need to run on every version of this system."""
    if SYSTEM == "darwin":
        # Rust targets 10.12 on Intel, where sockets cannot send without SIGPIPE.
        return {"MACOSX_DEPLOYMENT_TARGET": "11.0"}
    if SYSTEM == "win32":
        # Not every system has the Visual C++ runtime.
        flag, target = "+crt-static", "pc-windows-msvc"
    elif SYSTEM == "linux-musl":
        # Rust makes no shared libraries otherwise.
        flag, target = "-crt-static", "unknown-linux-musl"
    else:
        return {}
    machine = {"arm64": "aarch64", "x64": "x86_64"}[MACHINE]
    name = f"CARGO_TARGET_{machine}_{target}_RUSTFLAGS".upper().replace("-", "_")
    return {name: f"-Ctarget-feature={flag}"}


def natives() -> None:
    into = fresh(NATIVES / HOST)
    run("cargo", "build", "--release", "--locked", cwd=HERE / "c", **flags())
    built = HERE / "c/target/release"
    # Not `charon_c.lib`: a program would have to use the same C runtime.
    names = (library(built).name, "libcharon_c.a", "charon_c.dll.lib")
    for name in names:
        if (built / name).exists():
            shutil.copy(built / name, into)
    if SYSTEM == "darwin":
        # Its name is a path of the build directory otherwise. The change breaks the signature.
        name = into / "libcharon_c.dylib"
        run("install_name_tool", "-id", f"@rpath/{name.name}", name)
        run("codesign", "--force", "--sign", "-", name)
    if not LANGUAGES:
        return
    run("node", "build.ts", cwd=HERE / "node", **flags())
    shutil.copy(HERE / f"node/native/{HOST}.node", into / "charon.node")


def copy_tracked(into: pathlib.Path, *paths: str) -> None:
    """Copies what git tracks, or would, below the paths."""
    listed = run("git", "ls-files", "-co", "--exclude-standard", "--", *paths, cwd=ROOT)
    for name in listed.splitlines():
        if (ROOT / name).exists():
            (into / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / name, into / name)


def with_library() -> str:
    """Windows finds a library by PATH."""
    return os.pathsep.join((str(NATIVES / HOST), os.environ["PATH"]))


def pack_c() -> None:
    """The library, its header and the C++ interface, for GitHub Releases."""
    for system in systems():
        with tempfile.TemporaryDirectory() as scratch:
            name = f"charon-c-{VERSION}-{system.name}"
            top = pathlib.Path(scratch) / name
            copy_tracked(top, "bindings/c/include", "bindings/cpp/include")
            for part in ("c", "cpp"):
                shutil.move(top / "bindings" / part, top / part)
            (top / "bindings").rmdir()
            for part in ("cpp/CMakeLists.txt", "c/README.md", "cpp/README.md"):
                shutil.copy(HERE / part, top / part)
            for part in LICENSES:
                shutil.copy(ROOT / part, top)
            shutil.copytree(system, top / "lib", ignore=shutil.ignore_patterns("*.node"))
            with tarfile.open(PACKAGES / f"{name}.tar.gz", "w:gz") as archive:
                archive.add(top, name)


def try_c(scratch: pathlib.Path) -> None:
    name = f"charon-c-{VERSION}-{HOST}"
    with tarfile.open(PACKAGES / f"{name}.tar.gz") as archive:
        archive.extractall(scratch, filter="data")
    _ = (scratch / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.25)\nproject(try LANGUAGES CXX)\n"
        f"add_subdirectory({name}/cpp)\nadd_executable(try try.cpp)\n"
        "target_link_libraries(try PRIVATE charon::charon)\n"
    )
    _ = (scratch / "try.cpp").write_text(
        "#include <charon/charon.hpp>\nint main() { return charon::Engine::start() ? 0 : 1; }\n"
    )
    run("cmake", "-S", ".", "-B", "build", cwd=scratch)
    run("cmake", "--build", "build", "--config", "Release", cwd=scratch)
    if SYSTEM == "win32":
        run(scratch / "build/Release/try.exe", PATH=with_library())
    else:
        run(scratch / "build/try")


def pack_zig() -> None:
    """The sources, which `zig fetch` takes from a URL. The library comes from the C package."""
    with tempfile.TemporaryDirectory() as scratch:
        copy_tracked(pathlib.Path(scratch), "bindings/zig")
        top = pathlib.Path(scratch) / "bindings/zig"
        for name in LICENSES:
            shutil.copy(ROOT / name, top)
        with tarfile.open(PACKAGES / f"charon-zig-{VERSION}.tar.gz", "w:gz") as archive:
            archive.add(top, f"charon-zig-{VERSION}")


def try_zig(scratch: pathlib.Path) -> None:
    (scratch / "src").mkdir()
    _ = (scratch / "build.zig").write_text("""const std = @import("std");
pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const path = b.option([]const u8, "library-path", "").?;
    const charon = b.dependency("charon", .{ .target = target, .@"library-path" = path });
    const program = b.addExecutable(.{ .name = "try", .root_module = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .imports = &.{.{ .name = "charon", .module = charon.module("charon") }},
    }) });
    b.step("run", "").dependOn(&b.addRunArtifact(program).step);
}
""")
    _ = (scratch / "src/main.zig").write_text("""const std = @import("std");
const charon = @import("charon");
pub fn main(init: std.process.Init) !void {
    var engine: charon.Engine = undefined;
    try engine.init(init.io, .{});
    defer engine.deinit(init.io);
    try (try engine.sleep(init.io, .zero)).get();
}
""")
    _ = (scratch / "build.zig.zon").write_text(
        '.{ .name = .attempt, .version = "0.0.0", .fingerprint = 0x0, '
        '.minimum_zig_version = "0.17.1", .paths = .{""} }\n'
    )
    # Zig tells the fingerprint that the name needs.
    wrong = subprocess.run(
        ["zig", "build"], cwd=scratch, capture_output=True, text=True, check=False
    ).stderr
    manifest = scratch / "build.zig.zon"
    value = wrong.split("use this value: ")[1].split()[0]
    _ = manifest.write_text(manifest.read_text().replace("0x0", value))
    run("zig", "fetch", "--save=charon", PACKAGES / f"charon-zig-{VERSION}.tar.gz", cwd=scratch)
    run("zig", "build", "run", f"-Dlibrary-path={NATIVES / HOST}", cwd=scratch,
        PATH=with_library())  # fmt: skip


def pack_go() -> None:
    """Go takes the module from the repository, by the tag bindings/go/vX.Y.Z."""


def try_go(scratch: pathlib.Path) -> None:
    copy_tracked(scratch, "bindings/go")
    program = scratch / "try"
    program.mkdir()
    _ = (program / "go.mod").write_text(
        "module try\n\ngo 1.27\n\nrequire github.com/h3xc4t/charon/bindings/go v0.1.2\n"
        "replace github.com/h3xc4t/charon/bindings/go => ../bindings/go\n"
    )
    _ = (program / "main.go").write_text("""package main

import charon "github.com/h3xc4t/charon/bindings/go"

func main() {
	engine, err := charon.New(charon.Config{})
	if err != nil {
		panic(err)
	}
	if err := engine.Close(); err != nil {
		panic(err)
	}
}
""")
    at = NATIVES / HOST
    run("go", "run", ".", cwd=program, CGO_LDFLAGS=f"-L{at} -Wl,-rpath,{at}")


def pack_swift() -> None:
    """SwiftPM takes the package from the repository, by its tag X.Y.Z or vX.Y.Z."""


def try_swift(scratch: pathlib.Path) -> None:
    """A dependency by version, for which SwiftPM refuses the flags that a checkout may have."""
    source = scratch / "charon"
    copy_tracked(source, "Package.swift", "bindings/swift")
    git = ("git", "-c", "user.name=try", "-c", "user.email=try@example.invalid",
           "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false")  # fmt: skip
    run("git", "init", "-q", cwd=source)
    run("git", "add", "-f", ".", cwd=source)
    run(*git, "commit", "-q", "-m", "try", cwd=source)
    run(*git, "tag", f"v{VERSION}", cwd=source)
    program = scratch / "try"
    (program / "Sources/try").mkdir(parents=True)
    _ = (program / "Package.swift").write_text(
        "// swift-tools-version: 6.2\nimport PackageDescription\n"
        'let package = Package(name: "try", platforms: [.macOS(.v15)], dependencies: [\n'
        f'    .package(url: "file://{source}", from: "{VERSION}")\n], targets: [\n'
        '    .executableTarget(name: "try", dependencies: [\n'
        '        .product(name: "Charon", package: "charon")])\n])\n'
    )
    _ = (program / "Sources/try/main.swift").write_text(
        "import Charon\nlet engine = try Engine()\n"
        "try await engine.sleep(for: .zero)\nawait engine.close()\n"
    )
    at = NATIVES / HOST
    run("swift", "run", "-Xlinker", f"-L{at}", "-Xlinker", "-rpath", "-Xlinker", at, cwd=program)


def pack_node() -> None:
    into = fresh(HERE / "node/native")
    for system in systems():
        shutil.copy(system / "charon.node", into / f"{system.name}.node")
    for name in LICENSES:
        shutil.copy(ROOT / name, HERE / "node")
    try:
        shutil.rmtree(HERE / "node/dist", ignore_errors=True)
        run("npm", "run", "build", cwd=HERE / "node")
        run("npm", "pack", "--pack-destination", PACKAGES, cwd=HERE / "node")
    finally:
        for name in LICENSES:
            (HERE / "node" / name).unlink()


def try_node(scratch: pathlib.Path) -> None:
    _ = (scratch / "package.json").write_text('{"type": "module"}')
    run("npm", "install", "--ignore-scripts", PACKAGES / f"charon-io-{VERSION}.tgz", cwd=scratch)
    _ = (scratch / "try.js").write_text(
        'import { Engine } from "charon-io";\n'
        "await using engine = new Engine();\nawait engine.sleep(1);\n"
    )
    run("node", "try.js", cwd=scratch)


def pack_python() -> None:
    """The sources, and a wheel for this Python. The workflow builds the other wheels."""
    run("uvx", "maturin==1.17.0", "build", "--release", "--sdist", "-i", "python3",
        "-o", PACKAGES, cwd=HERE / "python")  # fmt: skip


def try_python(scratch: pathlib.Path) -> None:
    code = "import charon\nwith charon.Engine() as engine: assert engine.supports('Read')"
    for package in PACKAGES.glob("charon_io-*"):
        run("uv", "run", "--no-project", "--isolated", "--python", "python3",
            "--with", package, "python", "-c", code, cwd=scratch)  # fmt: skip


def pack_ruby() -> None:
    """The sources of charon and the binding, which RubyGems builds on installation."""
    with tempfile.TemporaryDirectory() as scratch:
        top = pathlib.Path(scratch)
        copy_tracked(top, "src", "tests/doctest", "build.rs", "Cargo.toml", "README.md", *LICENSES,
                     "bindings/c/src", "bindings/c/include", "bindings/c/Cargo.toml",
                     *(f"bindings/ruby/{part}" for part in (
                         "src", "lib", "sig", "build.rb", "build.rs", "extconf.rb", "README.md",
                         "Cargo.toml", "Cargo.lock")))  # fmt: skip
        shutil.copy(HERE / "ruby/charon-io.gemspec", top)
        run("gem", "build", "charon-io.gemspec",
            "--output", PACKAGES / f"charon-io-{GEM_VERSION}.gem", cwd=top)  # fmt: skip


def try_ruby(scratch: pathlib.Path) -> None:
    run("gem", "install", "--no-document", "--install-dir", scratch,
        PACKAGES / f"charon-io-{GEM_VERSION}.gem")  # fmt: skip
    code = "require 'charon'; Charon::Engine.open { |engine| engine.sleep(0).value }"
    run("ruby", "-e", code, cwd=scratch, GEM_HOME=str(scratch), GEM_PATH=str(scratch))


def pack_csharp() -> None:
    runtimes = fresh(HERE / "target/nuget") / "runtimes"
    for system in systems():
        name, machine = system.name.rsplit("-", 1)
        into = runtimes / f"{RIDS.get(name, name)}-{machine}" / "native"
        into.mkdir(parents=True)
        shutil.copy(library(system), into)
    for project in ("Charon.Interop", "Charon"):
        run("dotnet", "pack", f"src/{project}/{project}.csproj", "-o", PACKAGES,
            f"-p:CharonNatives={runtimes.parent}", cwd=HERE / "csharp")  # fmt: skip


def try_csharp(scratch: pathlib.Path) -> None:
    packages = {"NUGET_PACKAGES": str(scratch / "packages")}
    run("dotnet", "new", "console", "--name", "attempt", "--output", scratch / "attempt")
    program = scratch / "attempt"
    _ = (program / "nuget.config").write_text(
        "<configuration><packageSources><clear />"
        f'<add key="here" value="{PACKAGES}" /></packageSources></configuration>'
    )
    run("dotnet", "add", "package", "Charon.IO", "--version", VERSION, cwd=program, **packages)
    _ = (program / "Program.cs").write_text(
        "await using Charon.Engine engine = new();\nawait engine.SleepAsync(TimeSpan.Zero);\n"
    )
    run("dotnet", "run", cwd=program, **packages)


def pom(name: str, description: str, dependencies: list[tuple[str, str, str]]) -> str:
    listed = "".join(
        f"    <dependency><groupId>{group}</groupId><artifactId>{artifact}</artifactId>"
        f"<version>{version}</version></dependency>\n"
        for group, artifact, version in dependencies
    )
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>{GROUP}</groupId>
  <artifactId>{name}</artifactId>
  <version>{VERSION}</version>
  <name>{name}</name>
  <description>{description}</description>
  <url>https://github.com/h3xc4t/charon</url>
  <licenses>
    <license><name>MIT</name><url>https://opensource.org/license/mit</url></license>
    <license>
      <name>Apache-2.0</name><url>https://www.apache.org/licenses/LICENSE-2.0</url>
    </license>
  </licenses>
  <developers><developer><id>h3xc4t</id><url>https://github.com/h3xc4t</url></developer></developers>
  <scm>
    <connection>scm:git:https://github.com/h3xc4t/charon.git</connection>
    <url>https://github.com/h3xc4t/charon</url>
  </scm>
  <dependencies>
{listed}  </dependencies>
</project>
"""


def jar(path: pathlib.Path, *trees: tuple[pathlib.Path, str], manifest: str = "") -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("META-INF/MANIFEST.MF", f"Manifest-Version: 1.0\n{manifest}\n")
        for tree, prefix in trees:
            files = (
                [tree] if tree.is_file() else sorted(filter(pathlib.Path.is_file, tree.rglob("*")))
            )
            for file in files:
                inside = file.name if tree.is_file() else file.relative_to(tree).as_posix()
                archive.write(file, prefix + inside)


def pack_java() -> None:
    """A bundle for the Central Portal. Run kotlin/check.py first, which compiles both.

    With SIGN=1 gpg signs each file, which the portal requires.
    """
    java, kotlin = HERE / "java", HERE / "kotlin"
    top = fresh(HERE / "target/maven")
    licenses = [(ROOT / name, "META-INF/") for name in LICENSES]
    docs = fresh(HERE / "target/javadoc")
    jspecify = next((java / "target/jars").glob("jspecify-*.jar"))
    run("javadoc", "-quiet", "-Xdoclint:none", "--release", "25", "--module-path", jspecify,
        "-d", docs, *(java / "src/main/java").rglob("*.java"))  # fmt: skip
    libraries = [(library(system), f"charon-native/{system.name}/") for system in systems()]
    parts = (
        ("charon", "Completion-based system calls", java, [("org.jspecify", "jspecify", JSPECIFY)],
         [(java / "target/classes", ""), *libraries], [(docs, "")], "src/main/java", ""),
        ("charon-kotlin", "Coroutines for charon", kotlin,
         [(GROUP, "charon", VERSION), ("org.jetbrains.kotlin", "kotlin-stdlib", kotlin_version()),
          ("org.jetbrains.kotlinx", "kotlinx-coroutines-core", COROUTINES)],
         [(kotlin / "target/classes", "")], [(kotlin / "README.md", "")], "src/main",
         f"Automatic-Module-Name: {GROUP}.charon.kotlin\n"),
    )  # fmt: skip
    for name, description, home, dependencies, classes, documents, sources, manifest in parts:
        into = top / GROUP.replace(".", "/") / name / VERSION
        into.mkdir(parents=True)
        base = f"{name}-{VERSION}"
        _ = (into / f"{base}.pom").write_text(pom(name, description, dependencies))
        jar(into / f"{base}.jar", *classes, *licenses, manifest=manifest)
        jar(into / f"{base}-sources.jar", (home / sources, ""), *licenses)
        jar(into / f"{base}-javadoc.jar", *documents, *licenses)
        for file in sorted(into.iterdir()):
            if os.environ.get("SIGN"):
                run("gpg", "--detach-sign", "--armor", file)
            for kind in ("md5", "sha1", "sha256", "sha512"):
                digest = hashlib.new(kind, file.read_bytes()).hexdigest()
                _ = file.with_name(f"{file.name}.{kind}").write_text(digest)
    archive = PACKAGES / f"charon-maven-{VERSION}"
    _ = shutil.make_archive(str(archive), "zip", top)


def kotlin_version() -> str:
    # It prints a line like: Kotlin version 2.5.0-release-123 (JRE 27)
    return run("kotlin", "-version").split()[2].split("-")[0]


def try_java(scratch: pathlib.Path) -> None:
    with zipfile.ZipFile(PACKAGES / f"charon-maven-{VERSION}.zip") as archive:
        archive.extractall(scratch)
    found = next(scratch.rglob(f"charon-{VERSION}.jar"))
    _ = (scratch / "Try.java").write_text(
        "import io.github.h3xc4t.charon.Engine;\n"
        "void main() {\n"
        "    try (var engine = new Engine()) {\n"
        "        engine.sleep(java.time.Duration.ZERO).join();\n    }\n}\n"
    )
    run("java", "--enable-native-access=ALL-UNNAMED", "-cp", found, scratch / "Try.java")
    if shutil.which("kotlinc") is None:
        print("kotlin was not tried: no kotlinc")
        return
    kotlin = next(scratch.rglob(f"charon-kotlin-{VERSION}.jar"))
    check = runpy.run_path(str(HERE / "kotlin/check.py"))
    coroutines = check["java_check"].fetch(*check["COROUTINES"])
    path = os.pathsep.join(map(str, (found, kotlin, coroutines)))
    _ = (scratch / "Try.kt").write_text(
        "import io.github.h3xc4t.charon.Engine\nimport io.github.h3xc4t.charon.kotlin.await\n"
        "import kotlinx.coroutines.runBlocking\n"
        "fun main() = Engine().use { engine ->\n"
        "    runBlocking { engine.sleep(java.time.Duration.ZERO).await() }\n}\n"
    )
    program = scratch / "try.jar"
    # On Windows it is a batch file, whose arguments end at a semicolon.
    arguments = scratch / "arguments"
    _ = arguments.write_text(f'-classpath "{path}"'.replace("\\", "/"))
    run("kotlinc", scratch / "Try.kt", f"@{arguments}", "-include-runtime", "-d", program)
    path = os.pathsep.join((path, str(program)))
    run("java", "--enable-native-access=ALL-UNNAMED", "-cp", path, "TryKt")


def guide(name: str, scratch: pathlib.Path) -> None:
    """Writes the files of the guide and runs its commands, in their order."""
    text = (ROOT / f"docs/quickstart/{name}.md").read_text()
    text = text.replace("SYSTEM=linux-x64 ", f"SYSTEM={HOST} ")
    if set(re.findall(r"h3xc4t[/:]\S*?(\d+\.\d+\.\d+)", text)) - {VERSION}:
        sys.exit(f"The guide {name} names another version than {VERSION}")
    if "PUBLISHED" not in os.environ:
        for published, local in LOCAL.items():
            text = text.replace(published, local)
    # Installers that would write to the home directory write here.
    home = scratch / "home"
    variables = {
        "CHARON": str(ROOT), "GEM_HOME": str(home), "GEM_PATH": str(home),
        "DOTNET_CLI_HOME": str(home), "NUGET_PACKAGES": str(home / "nuget"),
    }  # fmt: skip
    commands = ["set -eu", "mkdir project && cd project"]
    blocks = re.finditer(r"(?:\bthis in\s+`([^`]+)`:\n\n)?^```(\w+)\n(.*?)^```$", text, re.M | re.S)
    for count, (file, language, body) in enumerate(block.groups() for block in blocks):
        if language == "sh":
            commands.append(body)
        elif file:
            _ = (scratch / str(count)).write_text(body)
            commands.append(f'mkdir -p "$(dirname {file})" && cp "{scratch}/{count}" {file}')
    printed = run("bash", "-c", "\n".join(commands), cwd=scratch, **variables)
    if not printed.endswith("hello from charon\ncanceled after 100 ms\n"):
        sys.exit(f"{printed}\nThe guide {name} printed something else")


def main() -> None:
    what, *names = sys.argv[1:] or [""]
    if what == "natives":
        natives()
        return
    if what == "guide":
        every = {path.stem for path in (ROOT / "docs/quickstart").glob("*.md")}
        for name in names or sorted(every - {"README", "csharp"}):
            print("## guide", name, flush=True)
            with tempfile.TemporaryDirectory() as scratch:
                guide(name, pathlib.Path(scratch).resolve())
            print(name, "works")
        return
    if what not in ("pack", "try"):
        sys.exit(__doc__)
    PACKAGES.mkdir(parents=True, exist_ok=True)
    for name in names or ["c", "go", "java", "node", "python", "ruby", "swift", "zig"]:
        print("##", what, name, flush=True)
        if what == "pack":
            globals()[f"pack_{name}"]()
            continue
        with tempfile.TemporaryDirectory() as scratch:
            globals()[f"try_{name}"](pathlib.Path(scratch).resolve())
        print(name, "works")


if __name__ == "__main__":
    main()
