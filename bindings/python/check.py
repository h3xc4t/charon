#!/usr/bin/env python3
"""Build and test the binding on each supported Python with `uv`, then run the checkers.

The checkers run on the newest version only.
"""

import os
import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
VERSIONS = ("3.12", "3.15t", "3.15+gil")
TOOLS = ("maturin==1.17.0", "pytest", "mypy", "basedpyright", "ruff")


def main() -> None:
    environment = HERE / "target" / "venv"
    scripts = environment / ("Scripts" if os.name == "nt" else "bin")
    variables = os.environ | {
        "VIRTUAL_ENV": str(environment),
        "PATH": f"{scripts}{os.pathsep}{os.environ['PATH']}",
    }

    def run(*command: str) -> None:
        print("+", *command, flush=True)
        # Windows would look for the program on this process's path.
        program = shutil.which(command[0], path=variables["PATH"]) or command[0]
        _ = subprocess.run((program, *command[1:]), check=True, cwd=HERE, env=variables)

    versions = sys.argv[1:] or VERSIONS
    for version in versions:
        # uv finds "+gil" only if it is installed, and may take "3.15" for the free-threaded one.
        run("uv", "python", "install", "-q", version.removesuffix("+gil"))
        run("uv", "venv", "-q", "--clear", "--python", version, str(environment))
        run("uv", "pip", "install", "-q", *TOOLS)
        run("maturin", "develop", "-q")
        run("python", "-VV")
        run("python", "-X", "dev", "-m", "pytest", "-q")
    run("ruff", "check", ".")
    run("ruff", "format", "--check", ".")
    run("mypy", "charon", "tests")
    run("basedpyright")
    run("python", "-m", "mypy.stubtest", "charon._native")


if __name__ == "__main__":
    main()
