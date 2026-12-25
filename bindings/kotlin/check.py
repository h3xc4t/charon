#!/usr/bin/env python3
"""Check the Java binding, then build and test the Kotlin one on the same JDK homes.

Takes the arguments of `../java/check.py`, and needs `kotlinc` and `ktlint` on the path.
"""

import importlib.util
import os
import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
TARGET = HERE / "target"
JAVA = HERE.parent / "java"
COROUTINES = (
    "org/jetbrains/kotlinx/kotlinx-coroutines-core-jvm/1.11.0/kotlinx-coroutines-core-jvm-1.11.0.jar",
    "d1d75aa01dffbb4d1c520e67e4c4e7f5f6174718e7cb4632412503f2f0e604fa",
)
STRICT = (
    "-Werror", "-progressive", "-Xexplicit-api=strict", "-Xreturn-value-checker=full",
    "-jvm-target", "25",
)  # fmt: skip

spec = importlib.util.spec_from_file_location("java_check", JAVA / "check.py")
assert spec is not None and spec.loader is not None  # noqa: S101 - for the type checker
java_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(java_check)


def run(*command: object) -> None:
    print("+", *(str(part)[:60] for part in command[:4]), flush=True)
    program = shutil.which(str(command[0])) or str(command[0])
    _ = subprocess.run([program, *map(str, command[1:])], check=True, cwd=HERE)


def main() -> None:
    java_check.main()
    homes = [pathlib.Path(home) for home in sys.argv[1:] or [os.environ["JAVA_HOME"]]]
    coroutines = java_check.fetch(*COROUTINES)
    jars = java_check.TARGET / "jars"
    junit = next(jars.glob("junit-*.jar"))
    jspecify = next(jars.glob("jspecify-*.jar"))
    java_classes, classes, tests = JAVA / "target/classes", TARGET / "classes", TARGET / "tests"
    shutil.rmtree(TARGET, ignore_errors=True)

    run("ktlint", "src/**/*.kt")
    compiler = ["kotlinc", "-jdk-home", homes[0], *STRICT]
    path = [java_classes, coroutines, jspecify]
    run(*compiler, "-classpath", os.pathsep.join(map(str, path)), "-d", classes, HERE / "src/main")
    path += [classes, junit]
    # The tests have no interface of their own, so explicit-api would only add noise.
    options = [part for part in compiler if part != "-Xexplicit-api=strict"]
    run(*options, "-classpath", os.pathsep.join(map(str, path)), "-d", tests, HERE / "src/test")

    stdlib = pathlib.Path(shutil.which("kotlinc") or "").resolve().parent.parent / "lib"
    if not (stdlib / "kotlin-stdlib.jar").exists():
        stdlib = stdlib.parent / "libexec" / "lib"
    path = [java_classes, classes, tests, coroutines, stdlib / "kotlin-stdlib.jar"]
    for home in homes:
        run(
            home / "bin" / "java", "-ea", "-Xcheck:jni", "--illegal-native-access=deny",
            "--enable-native-access=ALL-UNNAMED", f"-Dcharon.library={java_check.library()}",
            "-jar", junit, "execute", "--disable-banner", "--details=summary",
            "--fail-if-no-tests", "-cp", os.pathsep.join(map(str, path)), "--scan-classpath", tests,
        )  # fmt: skip


if __name__ == "__main__":
    main()
