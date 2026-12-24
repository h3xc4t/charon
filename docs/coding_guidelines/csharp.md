# C# guidelines

Write C# 15 on .NET 11 and keep .NET 10 working, the long-term release with C# 14. Read this with the [shared rules](README.md).

## 1. Enforcement

| Level | Use |
|---|---|
| Types | `readonly record struct` for units, unions, nullable references, `ref struct` |
| Compile-time evaluation | Constant expressions only |
| Lint | .NET analyzers at `latest-all`, warnings as errors |
| Proof | None |
| Test | xUnit or MSTest |
| Debug assertion | `Debug.Assert` |
| Runtime error | A typed exception |

## 2. Project baseline

```xml
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net11.0</TargetFramework>
    <Nullable>enable</Nullable>
    <ImplicitUsings>enable</ImplicitUsings>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
    <AnalysisLevel>latest-all</AnalysisLevel>
    <EnforceCodeStyleInBuild>true</EnforceCodeStyleInBuild>
    <CheckForOverflowUnderflow>true</CheckForOverflowUnderflow>
  </PropertyGroup>
</Project>
```

```ini
root = true
[*.cs]
# A discarded result needs an explicit `_ =`.
dotnet_diagnostic.IDE0058.severity = error
csharp_style_unused_value_expression_statement_preference = discard_variable
# Unions are not meant for equality comparison.
dotnet_diagnostic.CA1815.severity = none
```

To support .NET 10 from the same project, add `net10.0` to `TargetFrameworks`, set `LangVersion` to 14 and use the closed hierarchy under [older versions](#older-versions). IDE0058 makes an ignored result an error. Write `_ = Call();` when you mean it. A `#pragma warning disable` names one rule and has a comment. Ban single APIs with `Microsoft.CodeAnalysis.BannedApiAnalyzers`.

## 3. Types and state

```csharp
namespace Charon;

public readonly record struct FileOffset(ulong Bytes);

public readonly record struct ByteCount(uint Bytes);

public sealed record Completed(ByteCount Transferred);

public sealed record Cancelled(ByteCount Partial);

public sealed record Failed(int RawOsError);

public union Outcome(Completed, Cancelled, Failed);

public static class Reads
{
    public static ByteCount Transferred(Outcome outcome) => outcome switch
    {
        Completed completed => completed.Transferred,
        Cancelled cancelled => cancelled.Partial,
        Failed => new ByteCount(0),
    };

    public static FileOffset ReadEnd(FileOffset offset, ByteCount length) =>
        new(checked(offset.Bytes + length.Bytes));
}
```

- A `switch` expression over a union without a default arm reports a missing case as CS8509.
- `default(ByteCount)` always exists and skips the constructor. Make zero a valid value, or check at use.
- The compiler does not follow open and closed states. Throw `ObjectDisposedException`.

## 4. Compile-time evaluation

There is no static assertion. Test `Unsafe.SizeOf<T>()` and `Marshal.OffsetOf<T>` for each record.

## 5. Failures

Throw one exception type with the raw OS code. Offer `Try...` methods for expected refusals. Return partial progress as a value. Rethrow with `throw;`.

## 6. Control flow

Use `using` or `await using` for every owner. Return early.

## 7. Arithmetic

Integers wrap unless the context is `checked`. The project setting turns checking on. Write `unchecked(...)` where wrapping is meant.

## 8. Allocation and ownership

Wrap each native handle in a `SafeHandle`. Borrow with `ReadOnlySpan<T>`. Memory in flight must be native or pinned: prefer buffers that the engine owns.

## 9. Data layout and dispatch

Use `[StructLayout(LayoutKind.Sequential)]` with blittable fields for ABI records. Use `switch` expressions for behavior.

## 10. Concurrency

Return `ValueTask` or `Task`, and use `ConfigureAwait(false)` in the library. A `CancellationToken` requests an engine cancel, and the task ends after the terminal completion. Never write `async void`. A finalizer runs on its own thread, so a `SafeHandle` hands the release to the owner thread.

## 11. Wire formats

Use `BinaryPrimitives` with the byte order in the method name. Check the length first. Test a received enum value before the cast, which accepts any number.

## 12. Unsafe boundaries

Keep `AllowUnsafeBlocks` to one interop project. Use `[LibraryImport]`. An exception that leaves an `[UnmanagedCallersOnly]` method ends the process: catch everything in it. The new memory-safety rules of C# 15 are a preview, so do not depend on them.

## 13. Dependencies

Ship none. Lock packages with `RestorePackagesWithLockFile`.

## 14. Public APIs

Seal classes. Track the surface with the public API analyzer. Adding a case to a public union breaks callers.

## 15. Verification

Test on .NET 10 and 11. Race `Dispose` against `CancellationToken` in a test.

## 16. Numerical contracts

Use `TimeSpan` for time. Its unit is 100 ns: state the rounding.

## 17. Numerical libraries

None is needed.

## 18. Traits

Use records for values only. Owners keep reference equality.

## Older versions

C# 14 has no unions. Close a hierarchy with a private constructor:

```csharp
using System.Diagnostics;

namespace Charon;

public readonly record struct ByteCount(uint Bytes);

public abstract record Outcome
{
    private Outcome() { }

    public sealed record Completed(ByteCount Transferred) : Outcome;

    public sealed record Cancelled(ByteCount Partial) : Outcome;

    public sealed record Failed(int RawOsError) : Outcome;

    public ByteCount BytesMoved() => this switch
    {
        Completed completed => completed.Transferred,
        Cancelled cancelled => cancelled.Partial,
        Failed => new ByteCount(0),
        _ => throw new UnreachableException(),
    };
}
```

Turn CA1034 off for this, because the cases are nested types. The compiler cannot see that this set is closed, so a missing case fails only at run time. Test every case.
