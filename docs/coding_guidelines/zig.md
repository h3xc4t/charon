# Zig guidelines

Zig is before 1.0 and breaks code between releases. Pin one version, 0.17.1 here, in `build.zig.zon` and in CI. Read this with the [shared rules](README.md).

## 1. Enforcement

| Level | Use |
|---|---|
| Types | Non-exhaustive enums for units, tagged unions, optionals, error unions |
| Compile-time evaluation | `comptime` blocks with `@compileError` |
| Lint | None beyond the compiler, which rejects unused values and variables |
| Proof | None |
| Test | `zig build test` in Debug and ReleaseSafe |
| Debug assertion | `std.debug.assert`, safety checks |
| Runtime error | An error union with a named error set |

Zig has no destructors, no private fields and no move checking. A second close is a runtime matter.

## 2. Project baseline

Run `zig fmt --check` and the tests in Debug and ReleaseSafe. Ship ReleaseSafe: ReleaseFast and ReleaseSmall remove the checks for overflow, bounds and `unreachable`.

## 3. Types and state

```zig
const std = @import("std");

const FileOffset = enum(u64) { _ };
const ByteCount = enum(u32) { _ };

const ReadArgs = extern struct {
    offset: u64,
    length: u32,
    reserved: u32 = 0,
};
comptime {
    if (@sizeOf(ReadArgs) != 16) @compileError("ReadArgs must match charon.h");
}

const Outcome = union(enum) {
    completed: u32,
    cancelled: u32,
    failed: i32,

    fn transferred(outcome: Outcome) u32 {
        return switch (outcome) {
            .completed, .cancelled => |bytes| bytes,
            .failed => 0,
        };
    }
};

fn readEnd(offset: FileOffset, length: ByteCount) error{Overflow}!FileOffset {
    const end = try std.math.add(u64, @backingInt(offset), @backingInt(length));
    return @fromBackingInt(end);
}

test "the end of a read is checked" {
    const end = try readEnd(@fromBackingInt(4096), @fromBackingInt(512));
    try std.testing.expectEqual(4608, @backingInt(end));
    const last: FileOffset = @fromBackingInt(std.math.maxInt(u64));
    try std.testing.expectError(error.Overflow, readEnd(last, @fromBackingInt(1)));
    try std.testing.expectEqual(7, (Outcome{ .cancelled = 7 }).transferred());
}
```

- `enum(u64) { _ }` is a distinct integer type without named values. Swapped units fail to compile.
- Switch without `else` on your own unions, so that a new case breaks the build.
- Give each state its own struct. `close` takes the engine by value and returns the draining state. Set the old variable to `undefined` to make later use visible in Debug.

## 4. Compile-time evaluation

Check sizes, offsets and tables in `comptime` blocks. Generic functions check their type arguments first and explain a refusal with `@compileError`. Code that nothing refers to is not analyzed: reference every public declaration from a test.

## 5. Failures

Name the error set in public functions instead of inferring it with `!T`. Errors carry no data, so return the raw OS code in the outcome union. Never write `catch unreachable` for a failure that can happen.

## 6. Control flow

Pair each acquisition with `defer` or `errdefer` on the next line. Use `orelse return` and `try` to leave early.

## 7. Arithmetic

`+` traps in safe builds and is undefined in the fast ones. Use `std.math.add` for external values, `std.math.cast` to narrow, `+%` to wrap and `+|` to saturate. `@intCast` only asserts.

## 8. Allocation and ownership

Take a `std.mem.Allocator` parameter and return `error.OutOfMemory`. State who frees each slice. Slices do not track lifetimes.

## 9. Data layout and dispatch

Use `std.EnumArray` for tables indexed by enum. Use `extern struct` for the ABI only.

## 10. Concurrency

Write the order on every atomic operation. Support cancellation through `std.Io` by requesting an engine cancel and waiting for the terminal completion.

## 11. Wire formats

Read integers with `std.mem.readInt` and a named byte order. Use a `packed struct` with an explicit backing integer for bit fields. Turn a received integer into an enum only with a checked conversion.

## 12. Unsafe boundaries

Keep `@ptrCast`, `@alignCast`, `@ptrFromInt` and the translated C header in one file. Turn C pointers into slices or optionals there.

## 13. Dependencies

`@cImport` is gone in 0.17. Translate the C header in `build.zig`. Pin dependencies by hash.

## 14. Public APIs

Export the smallest set with `pub`. Fields are always visible, so document which ones callers must not touch.

## 15. Verification

Use `std.testing.allocator` to find leaks and `std.testing.checkAllAllocationFailures` to test each failing allocation.

## 16. Numerical contracts

One enum type per unit, as in section 3. State rounding for `@divFloor`, `@divTrunc` and `@divExact` by choosing one.

## 17. Numerical libraries

None is needed.

## 18. Traits

Zig has none. Check a type's declarations with `@hasDecl` at compile time, and give common operations their usual names: `init`, `deinit`, `format`.

## Older versions

Version 0.16 has `@intFromEnum` and `@enumFromInt` in place of `@backingInt` and `@fromBackingInt`. 0.17.1 still accepts the old names. Version 0.17 removes `**` and `errdefer |err|`, and changes `@bitCast`.
