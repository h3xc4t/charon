# Quickstarts

Each guide builds one small program that opens a file, writes to it, reads it
back, and cancels an operation that takes too long. It prints:

```text
hello from charon
canceled after 100 ms
```

| Language | Needs |
|---|---|
| [Rust](rust.md) | Rust 1.100 |
| [C](c.md) | A C11 compiler |
| [C++](cpp.md) | A C++23 compiler, CMake 3.25 |
| [Python](python.md) | Python 3.12 |
| [Node](node.md) | Node 24 |
| [Go](go.md) | Go 1.27, a C compiler |
| [Swift](swift.md) | Swift 6.4, macOS 15 or Linux |
| [Zig](zig.md) | Zig 0.17.1 |
| [C#](csharp.md) | .NET 10 |
| [Java](java.md) | Java 25 |
| [Kotlin](kotlin.md) | Kotlin 2.5, Java 25 |
| [Ruby](ruby.md) | Ruby 3.4, macOS or Linux |

The commands are for Unix shells. For Windows, and to build a binding from a
checkout, see the [READMEs of the bindings](../../README.md#language-bindings).

## Next steps

- [Concepts](../concepts.md): engines, completions, cancellation and opt-ins.
- [Troubleshooting](../troubleshooting.md): what common errors mean.
- [Coverage](../coverage.md): which operation runs on which system.

`PUBLISHED=1 python3 bindings/package.py guide` follows the guides in empty
directories and checks what the programs print. Without `PUBLISHED`, it takes
the packages built in the checkout.
