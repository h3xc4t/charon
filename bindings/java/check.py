#!/usr/bin/env python3
"""Build the binding with the newest JDK, and test it on each JDK home given as an argument.

Without arguments it uses JAVA_HOME. The first JDK compiles, so name the newest one first.
"""

import hashlib
import os
import pathlib
import shutil
import subprocess
import sys
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
TARGET = HERE / "target"
LIBRARY = HERE.parent / "c" / "target" / "release"
CENTRAL = "https://repo1.maven.org/maven2/"
JARS = {
    "errorprone": (
        "com/google/errorprone/error_prone_core/2.54.0/error_prone_core-2.54.0-with-dependencies.jar",
        "e0d348616bc1634db1e885406c749462e5dbae3dd88cb9020dad1cb89d0af35d",
    ),
    "format": (
        "com/google/googlejavaformat/google-java-format/2.0.0/google-java-format-2.0.0-all-deps.jar",
        "c78feb48c549fa7114b7ea11db3b456808f7b371ffe84e6643a44dd2f9588639",
    ),
    "nullaway": (
        "com/uber/nullaway/nullaway/0.14.4/nullaway-0.14.4.jar",
        "98c2efffc689fe6061b62da5390f6bbd53ddd88445b22d46e8946665669044ed",
    ),
    "jspecify": (
        "org/jspecify/jspecify/1.0.1/jspecify-1.0.1.jar",
        "070d75f261fe4c5b8202508366715f7f2d4660f88c8ef7e6d3575e48c9683b66",
    ),
    "junit": (
        "org/junit/platform/junit-platform-console-standalone/6.1.3/junit-platform-console-standalone-6.1.3.jar",
        "e62b96ac475dbcde8599ea905d088f65d90778f86e259b856a49fa5c4ea256ec",
    ),
    "dataflow-nullaway": (
        "org/checkerframework/dataflow-nullaway/4.3.1/dataflow-nullaway-4.3.1.jar",
        "dc7b9ceddc9a68a1ffa9d66b5d62967ca3843712a671127c5a6c184f23a4f940",
    ),
    "checker-qual": (
        "org/checkerframework/checker-qual/4.3.1/checker-qual-4.3.1.jar",
        "66c061a19e20fb005c173169534aba7bf78e904a8a6da6fe8c6e97d277f6d347",
    ),
    "dataflow": (
        "io/github/eisop/dataflow-errorprone/3.55.1-eisop1/dataflow-errorprone-3.55.1-eisop1.jar",
        "a1e06a099696be94db112854372c365f68d0297ce6f38e40211973fe7a9c4192",
    ),
}
INTERNALS = ("api", "code", "comp", "file", "main", "model", "parser", "processing", "tree", "util")
STRICT = (
    "--release", "25", "-Xlint:all", "-Werror",
    "-XDcompilePolicy=simple", "--should-stop=ifError=FLOW", "-XDaddTypeAnnotationsToSymbol=true",
    "-Xplugin:ErrorProne -Xep:CheckReturnValue:ERROR -Xep:NullAway:ERROR"
    " -XepOpt:NullAway:OnlyNullMarked=true -XepOpt:CheckReturnValue:CheckAllMethods=true",
)  # fmt: skip


def run(*command: object, cwd: pathlib.Path = HERE) -> None:
    print("+", *(str(part)[:60] for part in command[:6]), flush=True)
    _ = subprocess.run([str(part) for part in command], check=True, cwd=cwd)


def fetch(path: str, digest: str) -> pathlib.Path:
    jar = TARGET / "jars" / path.rsplit("/", 1)[1]
    if not jar.exists():
        jar.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(CENTRAL + path) as response:  # noqa: S310 - a fixed address
            content = response.read()
        if hashlib.sha256(content).hexdigest() != digest:
            sys.exit(f"{path} has another checksum")
        _ = jar.write_bytes(content)
    return jar


def library() -> pathlib.Path:
    names = ("libcharon_c.dylib", "libcharon_c.so", "charon_c.dll")
    return next(LIBRARY / name for name in names if (LIBRARY / name).exists())


def main() -> None:
    homes = [pathlib.Path(home) for home in sys.argv[1:] or [os.environ["JAVA_HOME"]]]
    run("cargo", "build", "--release", cwd=HERE.parent / "c")
    jars = {name: fetch(path, digest) for name, (path, digest) in JARS.items()}
    classes, tests = TARGET / "classes", TARGET / "tests"
    for old in (classes, tests):
        shutil.rmtree(old, ignore_errors=True)

    exports = [
        f"--add-exports=jdk.compiler/com.sun.tools.javac.{part}=ALL-UNNAMED" for part in INTERNALS
    ]
    # `--replace` instead of the last two options formats the files.
    run(
        homes[0] / "bin" / "java", *exports, "-jar", jars["format"], "--aosp",
        "--dry-run", "--set-exit-if-changed", *sorted((HERE / "src").rglob("*.java")),
    )  # fmt: skip
    javac = homes[0] / "bin" / "javac"
    exports = [f"-J{option}" for option in exports]
    opens = [
        f"-J--add-opens=jdk.compiler/com.sun.tools.javac.{part}=ALL-UNNAMED"
        for part in ("code", "comp")
    ]
    checkers = os.pathsep.join(
        str(jars[name])
        for name in ("errorprone", "dataflow", "nullaway", "dataflow-nullaway", "checker-qual")
    )
    compiler = [javac, *exports, *opens, *STRICT, "-processorpath", checkers]
    sources = sorted((HERE / "src/main/java").rglob("*.java"))
    run(*compiler, "--module-path", jars["jspecify"], "-d", classes, *sources)
    sources = sorted((HERE / "src/test/java").rglob("*.java"))
    path = os.pathsep.join(str(part) for part in (classes, jars["jspecify"], jars["junit"]))
    run(*compiler, "-classpath", path, "-d", tests, *sources)

    options = [
        "-ea",
        "-Xcheck:jni",
        "--illegal-native-access=deny",
        f"-Dcharon.library={library()}",
    ]
    for home in homes:
        java = home / "bin" / "java"
        run(java, "-version")
        run(
            java, *options, "--enable-native-access=ALL-UNNAMED",
            f"-Dcharon.header={HERE.parent / 'c/include/charon.h'}",
            f"-Dcharon.vectors={HERE.parent / 'c/tests/vectors.txt'}",
            "-jar", jars["junit"], "execute", "--disable-banner", "--details=summary",
            "--fail-if-no-tests", "-cp", os.pathsep.join(map(str, (classes, tests))),
            "--scan-classpath", tests,
        )  # fmt: skip


if __name__ == "__main__":
    main()
