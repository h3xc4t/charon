# Swift guidelines

Write Swift 6.4 in the Swift 6 language mode. Of the bindings, Swift comes closest to Rust: it has move-only types and checks data races at compile time. Read this with the [shared rules](README.md).

## 1. Enforcement

| Level | Use |
|---|---|
| Types | `~Copyable`, `consuming`, `Sendable`, enums, typed throws |
| Compile-time evaluation | None that is stable |
| Lint | Compiler warnings as errors, strict memory safety, SwiftLint |
| Proof | None |
| Test | Swift Testing, TSan |
| Debug assertion | `assert` |
| Runtime error | `throws(E)` |

## 2. Project baseline

```text
-swift-version 6 -warnings-as-errors -strict-memory-safety
```

Type checking alone (`-typecheck`) does not run the ownership and race checks. CI must build the code.

## 3. Types and state

```swift
public struct FileOffset: Hashable, Sendable {
    public let bytes: UInt64
    public init(bytes: UInt64) { self.bytes = bytes }
}

public struct ByteCount: Hashable, Sendable {
    public let bytes: UInt32
    public init(bytes: UInt32) { self.bytes = bytes }
}

public enum Outcome: Equatable, Sendable {
    case completed(ByteCount)
    case cancelled(partial: ByteCount)
    case failed(rawOSError: Int32)

    public var transferred: ByteCount {
        switch self {
        case .completed(let count), .cancelled(partial: let count): count
        case .failed: ByteCount(bytes: 0)
        }
    }
}

public enum RangeError: Error { case pastEnd }

public func readEnd(_ offset: FileOffset, _ length: ByteCount) throws(RangeError) -> FileOffset {
    let (end, overflow) = offset.bytes.addingReportingOverflow(UInt64(length.bytes))
    guard !overflow else { throw .pastEnd }
    return FileOffset(bytes: end)
}

public struct Engine: ~Copyable {
    private let raw: Int32

    public init(raw: Int32) { self.raw = raw }

    public consuming func close() -> Int32 {
        let raw = raw
        discard self
        return raw
    }

    deinit { /* reached only without close(): drain or leak here */ }
}

func demo() throws(RangeError) {
    let end = try readEnd(FileOffset(bytes: 4096), ByteCount(bytes: 512))
    precondition(end.bytes == 4608)
    let engine = Engine(raw: 3)
    let raw = engine.close()
    precondition(raw == 3)
}
```

- `consuming func close()` ends the value. A second call fails with `'engine' consumed more than once`.
- `discard self` skips `deinit` on the successful path. It works only when the stored fields need no cleanup of their own.
- A move-only value cannot be consumed inside a closure that captures it. An autoclosure counts, so take the result out before `precondition`.
- Do not write `default` in a `switch` over your own enum.

## 4. Compile-time evaluation

There is no stable static assertion. Test `MemoryLayout<T>.size`, `stride` and field offsets.

## 5. Failures

Use `throws(E)` with one error enum that keeps the raw OS code. Return partial progress as a value. Never write `try!` or `as!`.

## 6. Control flow

Leave early with `guard`. Release with `defer`.

## 7. Arithmetic

`+` traps on overflow, which ends the program. For external values use `addingReportingOverflow` and `T(exactly:)`. Wrap on purpose with `&+`.

## 8. Allocation and ownership

Borrow memory as `Span` or `MutableSpan`, whose lifetime the compiler checks. Allocation failure ends the program, so bound every external size first.

## 9. Data layout and dispatch

Use enums with associated values. Swift does not promise a struct's layout: declare ABI records in the C header.

## 10. Concurrency

Give the engine an actor whose custom executor is the owner thread. Tasks move between threads, engine calls must not. Request a cancel from `withTaskCancellationHandler` and still await the terminal completion. Each `@unchecked Sendable` and `nonisolated(unsafe)` needs a comment with the proof.

## 11. Wire formats

Load integers with `loadUnaligned(as:)` and `UInt32(bigEndian:)`. Check the length first.

## 12. Unsafe boundaries

Strict memory safety demands the word `unsafe` at each unsafe expression. Keep those in one module. Never let a pointer leave its `withUnsafe...` closure.

## 13. Dependencies

The binding needs the standard library. Pin packages with `Package.resolved`.

## 14. Public APIs

A discarded result is a warning by default, so use `@discardableResult` almost never. Mark enums that may grow with `@nonexhaustive`, or document it. Prefer `package` access to `public` for shared internals.

## 15. Verification

Run tests with TSan and ASan. Pin rejections with `-verify` and `// expected-error`.

## 16. Numerical contracts

Use `Duration` for time.

## 17. Numerical libraries

None is needed.

## 18. Traits

Declare `Sendable` on public types: it is not inferred for them. Add `Hashable` and `Equatable` to values. Owners are `~Copyable`.

## Older versions

Typed throws and `~Copyable` structs exist throughout Swift 6. `Span` and strict memory safety need 6.2.
