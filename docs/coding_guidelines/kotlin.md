# Kotlin guidelines

Write Kotlin 2.5 and emit JVM 21 bytecode. These rules cover Kotlin/JVM. Read this with the [shared rules](README.md) and the [Java guide](java.md) for everything about the JVM itself.

## 1. Enforcement

| Level | Use |
|---|---|
| Types | Value classes, sealed interfaces, nullability, opt-in markers |
| Compile-time evaluation | `const val` only |
| Lint | Compiler warnings as errors, the return value checker, detekt |
| Proof | Lincheck for concurrent code |
| Test | kotlin.test, `runTest` for coroutines |
| Debug assertion | `assert`, active only with `-ea` |
| Runtime error | `require`, `check`, a typed exception |

## 2. Project baseline

```text
-Werror -progressive -Xexplicit-api=strict -Xreturn-value-checker=full -jvm-target 21
```

`full` reports ignored results of every function. The default, `check`, covers only marked ones. A `@Suppress` names one warning and has a comment.

## 3. Types and state

```kotlin
package charon

@JvmInline
public value class FileOffset(public val bytes: Long) {
    init {
        require(bytes >= 0) { "offset must not be negative" }
    }
}

@JvmInline
public value class ByteCount(public val bytes: Int) {
    init {
        require(bytes >= 0) { "count must not be negative" }
    }
}

public sealed interface Outcome {
    public data class Completed(val transferred: ByteCount) : Outcome

    public data class Cancelled(val partial: ByteCount) : Outcome

    public data class Failed(val rawOsError: Int) : Outcome
}

public fun transferred(outcome: Outcome): ByteCount =
    when (outcome) {
        is Outcome.Completed -> outcome.transferred
        is Outcome.Cancelled -> outcome.partial
        is Outcome.Failed -> ByteCount(0)
    }

public fun readEnd(offset: FileOffset, length: ByteCount): FileOffset =
    FileOffset(Math.addExact(offset.bytes, length.bytes.toLong()))

@RequiresOptIn(level = RequiresOptIn.Level.ERROR, message = "The caller must uphold the SAFETY section.")
@Retention(AnnotationRetention.BINARY)
@Target(AnnotationTarget.FUNCTION, AnnotationTarget.CLASS)
public annotation class UnsafeCharonApi

@UnsafeCharonApi
public fun adviseVouch(): Boolean = true
```

- A value class costs no object in most uses, and swapped units fail to compile.
- Do not write `else` in a `when` over a sealed type.
- The compiler does not follow open and closed states. Check with `check(...)`.

## 4. Compile-time evaluation

`const val` takes primitives and strings only. Test tables and layouts.

## 5. Failures

Throw a typed exception with the raw OS code, or return a sealed result. Do not catch `CancellationException` with other exceptions: `runCatching` around a suspending call does just that. Never write `!!`.

## 6. Control flow

Use `use { }` for every closeable. Return early with `?: return`.

## 7. Arithmetic

Integers wrap silently, including `ULong`. Use `Math.addExact`. Check the range before `toInt()`, which truncates.

## 8. Allocation and ownership

As in the [Java guide](java.md#8-allocation-and-ownership). A `List` may be a mutable list seen through a read-only type: copy it when you keep it.

## 9. Data layout and dispatch

Use an exhaustive `when`. Iterate enums through `entries`.

## 10. Concurrency

Offer `suspend` functions built on `suspendCancellableCoroutine`. On cancellation, request an engine cancel and keep the buffer until the terminal completion. Never use `GlobalScope`. Run the engine on one dedicated thread.

## 11. Wire formats

As in the [Java guide](java.md#11-wire-formats).

## 12. Unsafe boundaries

Mark each unsafe opt-in with a `@RequiresOptIn` annotation at level `ERROR`, as in the example. Callers then fail to compile until they accept it by name. Give every value from Java an explicit nullable or non-null type at once.

## 13. Dependencies

Ship `kotlinx-coroutines-core` with the suspending API and nothing else.

## 14. Public APIs

Strict API mode requires visibility and return types. Value classes have mangled names in Java, so offer Java callers the Java artifact. Do not publish `data class` types that may gain fields: `copy` and the constructor change.

## 15. Verification

Check the binary interface against a stored dump. Test coroutine cancellation at each stage of an operation.

## 16. Numerical contracts

Use `kotlin.time.Duration` for time.

## 17. Numerical libraries

None is needed.

## 18. Traits

Use `data class` for values only. Owners keep identity equality.

## Older versions

The return value checker is new in 2.5 as a stable feature. On an older compiler rely on detekt. Full value classes with several fields are still experimental: do not publish them.
