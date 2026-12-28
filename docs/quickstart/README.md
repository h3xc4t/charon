# Quickstarts

Each guide builds one small program that opens a file, writes to it, reads it
back, and cancels an operation that takes too long. It prints:

```text
hello from charon
canceled after 100 ms
```

| Language | Needs | Published |
|---|---|---|
| [Rust](rust.md) | Rust 1.100 | Yes |
| [C](c.md) | A C11 compiler | Yes |
| [C++](cpp.md) | A C++23 compiler, CMake 3.25 | Yes |
| [Python](python.md) | Python 3.12 | Not yet |
| [Node](node.md) | Node 24 | Not yet |
| [Go](go.md) | Go 1.27, a C compiler | Yes |
| [Swift](swift.md) | Swift 6.4, macOS 15 or Linux | Yes |
| [Zig](zig.md) | Zig 0.17.1 | Yes |
| [C#](csharp.md) | .NET 10 | Not yet |
| [Java](java.md) | Java 25 | Not yet |
| [Kotlin](kotlin.md) | Kotlin 2.5, Java 25 | Not yet |
| [Ruby](ruby.md) | Ruby 3.4, macOS or Linux | Not yet |

[Packages of the bindings](../releasing.md#packages-of-the-bindings) gives the
reasons and the registries.

## Build the packages

Rust, C, C++, Go, Swift and Zig need no checkout. The packages of the other
languages are not published yet, so build them. This needs Rust 1.100 or later,
Python 3.12, and Node 24 for the native module of Node:

```sh
git clone https://github.com/h3xc4t/charon
cd charon
(cd bindings/node && npm ci --ignore-scripts)
python3 bindings/package.py natives         # the native libraries of this system
python3 bindings/package.py pack python     # or: node, csharp, java, ruby, c, zig
export CHARON=$PWD
```

`java` holds Java and Kotlin. Compile both first, which needs `kotlinc` and
`ktlint`: `(cd bindings/kotlin && python3 check.py "$JAVA_HOME")`.

The packages are then in `$CHARON/bindings/target/packages`, and the libraries
in `$CHARON/bindings/target/natives`. The guides use the variable `CHARON`.
The commands are for Unix shells. For Windows, the [READMEs of the
bindings](../../README.md#language-bindings) tell how to build there.

## Next steps

- [Concepts](../concepts.md): engines, completions, cancellation and opt-ins.
- [Troubleshooting](../troubleshooting.md): what common errors mean.
- [Coverage](../coverage.md): which operation runs on which system.

`python3 bindings/package.py guide` follows every guide in an empty directory,
and checks what the program prints.
