# Java guidelines

Write for 25, the newest long-term release, and keep 21 working, the version most used. Read this with the [shared rules](README.md).

## 1. Enforcement

| Level | Use |
|---|---|
| Types | Records for units, sealed interfaces, `switch` without `default` |
| Compile-time evaluation | None. Check constants in a static initializer |
| Lint | `-Xlint:all -Werror`, Error Prone, NullAway with JSpecify |
| Proof | JBMC for bounded checks of pure code |
| Test | JUnit, jcstress for races |
| Debug assertion | `assert`, active only with `-ea` |
| Runtime error | A typed exception |

`javac` alone reports neither an ignored result nor a possible null. Error Prone and NullAway do.

## 2. Project baseline

```text
javac --release 21 -Xlint:all -Werror -XDcompilePolicy=simple
  --should-stop=ifError=FLOW -XDaddTypeAnnotationsToSymbol=true
  "-Xplugin:ErrorProne -Xep:CheckReturnValue:ERROR -Xep:NullAway:ERROR
   -XepOpt:NullAway:OnlyNullMarked=true
   -XepOpt:CheckReturnValue:CheckAllMethods=true"
```

Error Prone also needs the `--add-exports` options from its installation guide. Put `@NullMarked` on the module or on each package: NullAway skips code without it under this configuration. A `@SuppressWarnings` names one check and has a comment.

## 3. Types and state

```java
package charon;

import java.util.Objects;
import org.jspecify.annotations.NullMarked;

@NullMarked
public final class Reads {
    /** An offset. Java has no unsigned 64-bit type, so negative values are refused. */
    public record FileOffset(long bytes) {
        public FileOffset {
            if (bytes < 0) {
                throw new IllegalArgumentException("offset must not be negative");
            }
        }
    }

    public record ByteCount(int bytes) {
        public ByteCount {
            if (bytes < 0) {
                throw new IllegalArgumentException("count must not be negative");
            }
        }
    }

    public sealed interface Outcome permits Completed, Cancelled, Failed {}

    public record Completed(ByteCount transferred) implements Outcome {}

    public record Cancelled(ByteCount partial) implements Outcome {}

    public record Failed(int rawOsError) implements Outcome {}

    private Reads() {}

    public static ByteCount transferred(Outcome outcome) {
        return switch (Objects.requireNonNull(outcome)) {
            case Completed(ByteCount count) -> count;
            case Cancelled(ByteCount count) -> count;
            case Failed(int ignored) -> new ByteCount(0);
        };
    }

    public static FileOffset readEnd(FileOffset offset, ByteCount length) {
        return new FileOffset(Math.addExact(offset.bytes(), length.bytes()));
    }
}
```

- `@NullMarked` makes every type non-null unless it is marked `@Nullable`.
- Records check their value in the compact constructor.
- Do not write `default` in a `switch` over a sealed type. A new case then breaks the build.
- The compiler does not follow open and closed states. Keep the state in the object and throw `IllegalStateException`.

## 4. Compile-time evaluation

Only constant expressions of primitives and strings are evaluated. Test record layouts against the C header.

## 5. Failures

Throw one exception type that carries the normalized kind and the raw OS code. Return partial progress as a value of the sealed result. Never swallow `InterruptedException`: restore the flag.

## 6. Control flow

Use try-with-resources for every `AutoCloseable`. Return early.

## 7. Arithmetic

`int` and `long` wrap silently. Use `Math.addExact`, `Math.multiplyExact` and `Math.toIntExact`. `long` holds a `u64` only up to `Long.MAX_VALUE`: refuse the rest.

## 8. Allocation and ownership

Give the engine native memory, through direct buffers or an `Arena`. A heap array can move. Close explicitly. A `Cleaner` may only report a leak.

## 9. Data layout and dispatch

Use `EnumMap` for data and an exhaustive `switch` for behavior. Never store `ordinal()`.

## 10. Concurrency

Run the engine on a platform thread that it owns. A native call pins a virtual thread to its carrier, so waits do not belong there. Hand results over with `CompletableFuture`. `cancel` on that future only requests an engine cancel. Use `VarHandle` for ordered access. Structured concurrency is still a preview: do not publish it.

## 11. Wire formats

Set the byte order on each `ByteBuffer`, since its default is big-endian. Check `remaining()` first. Widen unsigned fields with `Integer.toUnsignedLong` and its relatives.

## 12. Unsafe boundaries

Do not use `sun.misc.Unsafe`. Keep JNI, or the FFM API, in one package that is not exported. The FFM API is final from version 22, so a build for 21 needs JNI. Users must pass `--enable-native-access` for the module.

## 13. Dependencies

Ship JSpecify annotations only. Error Prone and NullAway are build tools.

## 14. Public APIs

Export packages through `module-info.java`. Make classes `final` or `sealed`. Changing a record's components breaks callers.

## 15. Verification

Test on 21, 25 and 27, with `-ea` and `-Xcheck:jni`.

## 16. Numerical contracts

Use `Duration` for time. Convert to nanoseconds with an exact method.

## 17. Numerical libraries

None is needed.

## 18. Traits

Records have equality and a hash. Owners keep identity equality, and are neither `Cloneable` nor `Serializable`.

## Older versions

Records, sealed types and patterns in `switch` are all final in 21. On 21, avoid scoped values (final in 25) and the FFM API (final in 22).
