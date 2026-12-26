# Coding guidelines for the language bindings

These guides carry the [Rust guidelines](../rust-guidelines.md) and their enforcement ladder over to the languages of the [bindings roadmap](../roadmap/language-bindings.md). The Rust guide owns the general rules and their reasons. This page owns what the bindings share. Each language guide says how to apply a rule there, which tool enforces it, and which rules nothing enforces.

C, C++, Python, Go, Swift, Zig, Java, Kotlin, Node, Ruby and C# have a binding; the [roadmap](../roadmap/language-bindings.md) lists what each covers. The guides state the rules that each binding follows.

Sections 1–18 of every guide have the same numbers and topics as the Rust guide.

| Guide | Newest | Most common | Write for | Keep working on |
|---|---|---|---|---|
| [C](c.md) | C23 | Not measured | C23 | C11 in public headers, C17 in sources |
| [C++](cpp.md) | C++26 | C++17, then C++20 | C++23 | C++17 in public headers |
| [Zig](zig.md) | 0.17.1 | Not measured | 0.17.1 | The pinned version only |
| [Python](python.md) | 3.15 | 3.12 | 3.15 | 3.12 |
| [Java](java.md) | 27, LTS 25 | 21 | 25 | 21 |
| [Kotlin](kotlin.md) | 2.5 | Not measured | 2.5 | JVM 21 bytecode |
| [Swift](swift.md) | 6.4 | Not measured | 6.4 | Swift 6 language mode |
| [C#](csharp.md) | 15 on .NET 11 | 14 on .NET 10 LTS | 15 | 14 |
| [TypeScript](typescript.md) | 7.1 | 5.9, then 6.0 | 7.1 | 5.9 for consumers of the types |
| [Ruby](ruby.md) | 4.0 | 3.4 and 4.0 about equal | 4.0 | 3.4 |
| [Go](go.md) | 1.27 | 1.26 | 1.27 | 1.26 |

Versions are as of December 2026. The last column is the target for these guides. The roadmap decides the published support matrix.

## The ladder

Enforce each invariant at the highest level the language offers. The levels are those of the [Rust guide](../rust-guidelines.md#1-enforcement).

| Language | Types | Compile-time evaluation | Lint | Proof or model | Debug assertion |
|---|---|---|---|---|---|
| Rust | Ownership, typestate, exhaustive `match` | `const` assertions | Clippy | Kani, loom, Miri | `debug_assert!` |
| C | One-field structs, opaque pointers | `static_assert`, `constexpr` objects | Compiler warnings, `-fanalyzer`, clang-tidy | CBMC | `assert` |
| C++ | Move-only classes, `std::variant`, concepts | `static_assert`, `consteval` | Compiler warnings, clang-tidy | CBMC for C-like code | `assert`, C++26 contracts |
| Zig | `enum(u64) { _ }`, tagged unions, error unions | `comptime` with `@compileError` | None beyond the compiler | None | `std.debug.assert` |
| Python | `NewType`, unions, `assert_never`, through a checker | None | Ruff, mypy, basedpyright | CrossHair | `assert` |
| Java | Records, sealed interfaces | None | `-Xlint`, Error Prone, NullAway | JBMC | `assert` with `-ea` |
| Kotlin | Value classes, sealed interfaces, nullability | `const val` only | Compiler warnings, detekt | Lincheck for concurrency | `assert` with `-ea` |
| Swift | `~Copyable`, `Sendable`, typed throws | None stable | Compiler diagnostics, SwiftLint | None | `assert` |
| C# | Records, unions, nullable references | Constant expressions only | .NET analyzers | None | `Debug.Assert` |
| TypeScript | Branded types, discriminated unions | Type-level only | typescript-eslint | None | None |
| Ruby | RBS signatures, through Steep | None | RuboCop, Steep | None | None |
| Go | One-field structs, unexported fields | Constant array lengths | `go vet`, golangci-lint | None | None |

Unit tests and runtime errors exist everywhere, so the table omits them. "None" means no maintained, widely used tool is known, and the rule falls to the next level.

## Where each mistake is caught

**Compile** means the compiler rejects it by itself. **Warning** and **lint** need the guide's configuration, which turns both into errors. **Checker** is a separate type checker. **Run** means a runtime check that you write, or that the runtime supplies.

| Language | Swapped units | Missing case | Ignored result | Use after close | Null | Integer overflow |
|---|---|---|---|---|---|---|
| Rust | Compile | Compile | Warning | Compile | Compile | Checked call |
| C | Compile | Warning | Warning | Run | Warning, literals only | `ckd_add` |
| C++ | Compile | Compile, `std::visit` | Warning | Lint | References | Checked builtin |
| Zig | Compile | Compile | Compile | Run | Compile | Trap in safe builds |
| Python | Checker | Checker | Checker | Run | Checker | None in `int`; range check |
| Java | Compile | Compile | Lint | Run | Lint | `Math.addExact` |
| Kotlin | Compile | Compile | Warning | Run | Compile | `Math.addExact` |
| Swift | Compile | Compile | Warning | Compile | Compile | Trap |
| C# | Compile | Warning | Lint | Run | Warning | `checked` |
| TypeScript | Compile | Compile | Lint, promises only | Run | Compile | Range check |
| Ruby | Checker | Checker | None | Run | Checker | None in `Integer`; range check |
| Go | Compile | Lint | Lint, errors only | Run | Run | `bits.Add64` |

Only Rust and Swift stop a second use of a closed handle at compile time. Every other binding needs a state check in each method and a test for it.

## Rules for every binding

These follow from the [engine contract](../architecture.md#contract).

- **Validate again at the boundary.** A foreign type checker proves nothing about the caller. The C ABI checks every tag, length and pointer it is given, even when the wrapper has checked it.
- **Close explicitly.** Offer the language's scoped form (`with`, `use`, `using`, `defer`). A finalizer may run late, on any thread, or never. It may report or hand over a leak, but never closes the engine itself.
- **Keep the engine on its thread.** Check the owner thread on each call and report a mismatch as an error.
- **Keep native memory alive until terminal completion.** Cancelling a task, dropping a future or closing a wrapper frees nothing that the kernel can still reach.
- **Stop every exception at the boundary.** No panic, exception, `longjmp` or runtime exit crosses the C ABI. A callback catches everything and returns a status.
- **Keep both error codes.** An error carries the normalized kind and the raw OS code. A partial transfer is a value, not an error message.
- **Hold the unsigned 64-bit range.** Java, Kotlin, and JavaScript numbers cannot hold every `u64`. Refuse a value out of range. Never truncate it.
- **Name unsafe operations.** An opt-in that is `unsafe` in Rust says so in its name or by a marker the compiler enforces.
- **Wait before upgrading a dependency.** Keep the seven days of the [Rust guide](../rust-guidelines.md#13-dependencies): `min-release-age=7` for npm, `exclude-newer = "7 days"` for uv. For the other languages no setting is given here, so a reviewer checks the date. The rules of [`deny.toml`](../../deny.toml) for licenses and advisories apply to every ecosystem.
- **Generate tables from one definition.** Status codes, operation kinds and record layouts come from the C header or its generator. A test compares each binding with the header.

## Tests

Each language has a way to show that a misuse is rejected. Use it for every static rule, and make the test fail for the expected reason only.

| Language | Rejecting control |
|---|---|
| C, C++ | A CTest case that must fail to compile, matched on its diagnostic |
| Zig | A build step that expects a compile error |
| Python | `# type: ignore[code]` with `warn_unused_ignores` |
| Java, Kotlin | The compiler API in a test, matched on the diagnostic |
| Swift | `swiftc -frontend -typecheck -verify` with `// expected-error` |
| C# | The Roslyn API in a test, matched on the diagnostic ID |
| TypeScript | `// @ts-expect-error` |
| Ruby | A Steep run that must fail, matched on the diagnostic ID |
| Go | `go/types` in a test, matched on the message |

## Checked with

Every example compiles or type-checks, and the mistakes it guards against are rejected, with GCC 16.2, Clang 23.1, Zig 0.17.1, CPython 3.15, JDK 27, 25 and 21, Kotlin 2.5.0, Swift 6.4, .NET 11, TypeScript 7.1 and 6.0, Ruby 4.0 and Go 1.27. The examples, or the stated replacements for older versions, also compile or run on Zig 0.16.0, CPython 3.12, .NET 10, TypeScript 5.9, Ruby 3.4 and Go 1.26. The proof and model tools, detekt, SwiftLint and Sorbet are recommendations and were not run.
