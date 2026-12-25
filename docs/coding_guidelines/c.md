# C guidelines

Write C23. Public headers must also compile as C11, C17 and C++17, because their users choose the standard. Read this with the [shared rules](README.md).

## 1. Enforcement

| Level | Use |
|---|---|
| Types | One-field structs for units, opaque pointers for handles |
| Compile-time evaluation | `static_assert`, `constexpr` objects |
| Lint | GCC and Clang warnings as errors, `-fanalyzer`, clang-tidy |
| Proof | CBMC for arithmetic and bookkeeping |
| Test | Unit tests under ASan, UBSan and TSan |
| Debug assertion | `assert`, never with a side effect |
| Runtime error | A `[[nodiscard]]` status |

C has no ownership types, so nothing catches a second close at compile time. Set the caller's pointer to null on close and refuse null.

## 2. Project baseline

Build with GCC and with Clang: each finds mistakes that the other misses. GCC:

```text
-std=c23 -Werror -O2 -fanalyzer -fhardened
-Wall -Wextra -Wpedantic -Walloc-size -Walloc-zero -Walloca -Warith-conversion
-Warray-bounds=2 -Warray-parameter=2 -Wattribute-alias=2 -Wbidi-chars=ucn
-Wcalloc-transposed-args -Wcast-align=strict -Wcast-qual -Wconversion
-Wdangling-pointer=2 -Wdate-time -Wdouble-promotion -Wduplicated-branches
-Wduplicated-cond -Wflex-array-member-not-at-end -Wfloat-equal -Winvalid-utf8
-Wformat-overflow=2 -Wformat-signedness -Wformat-truncation=2 -Wformat=2
-Wimplicit-fallthrough=5 -Wlogical-op -Wmissing-declarations -Wmultichar
-Wnull-dereference -Wnormalized=nfc -Wpacked -Wpadded -Wpointer-arith -Wredundant-decls
-Wshadow -Wshift-negative-value -Wshift-overflow=2 -Wstrict-aliasing=3 -Wstring-compare
-Wswitch-default -Wswitch-enum -Wtrampolines -Wundef -Wuninitialized
-Wunused-const-variable=2 -Wunused-macros -Wuse-after-free=3 -Wvla-larger-than=0
-Wvector-operation-performance -Wwrite-strings -Wxor-used-as-pow -Wzero-length-bounds
-Wbad-function-cast -Wduplicate-decl-specifier -Winit-self -Wjump-misses-init
-Wmissing-prototypes -Wmissing-variable-declarations -Wnested-externs
-Wold-style-declaration -Wold-style-definition -Wstrict-prototypes -Wvla-parameter
```

Clang starts from every warning and names the few that do not apply:

```text
-std=c23 -Werror
-Weverything -Wno-pre-c23-compat -Wno-pre-c11-compat -Wno-c++98-compat
-Wno-declaration-after-statement -Wno-vla -Wno-unsafe-buffer-usage -Wno-nrvo
-Wno-covered-switch-default -Wno-padded -Wno-poison-system-directories
-Wno-implicit-void-ptr-cast
```

Never pass `-fwrapv`, `-ftrapv` or `-fno-strict-overflow`: they hide a mistake instead of naming the behavior. Format with clang-format (4 spaces, 100 columns, one parameter per line when wrapped). Suppress one warning at one place with a pragma and a reason.

## 3. Types and state

```c
#include <assert.h>
#include <stdckdint.h>
#include <stddef.h>
#include <stdint.h>

typedef struct { uint64_t bytes; } FileOffset;
typedef struct { uint32_t bytes; } ByteCount;

typedef struct {
    uint64_t offset;
    uint32_t length;
    uint32_t reserved;
} ReadArgs;
static_assert(sizeof(ReadArgs) == 16 && offsetof(ReadArgs, length) == 8);

enum Status : uint32_t { STATUS_OK = 0, STATUS_BUSY = 1, STATUS_RANGE = 2 };

[[nodiscard]] static enum Status read_end(
    const FileOffset offset,
    const ByteCount length,
    FileOffset out[static const restrict 1])
{
    uint64_t end = 0;
    if (ckd_add(&end, offset.bytes, length.bytes)) {
        return STATUS_RANGE; /* *out is untouched */
    }
    *out = (FileOffset){.bytes = end};
    return STATUS_OK;
}
int main(void)
{
    FileOffset end = {};
    const enum Status status = read_end((FileOffset){.bytes = 4096}, (ByteCount){.bytes = 512}, &end);
    return status == STATUS_OK && end.bytes == 4608 ? 0 : 1;
}
```

- Two `typedef uint64_t` names are the same type. A struct with one field is not, so swapped arguments fail to compile.
- Give internal enums a fixed underlying type. In the ABI use `uint32_t` with named constants: a caller can store any integer in an enum.
- `-Wswitch-enum` reports a missing case even when there is a `default`. Keep the `default` for values that arrive from outside.
- Mark every local, parameter and pointer `const` unless it changes. Initialize at the declaration, with designated initializers or `= {}`.
- Model state with separate handle types, such as `charon_engine` and `charon_draining`.

## 4. Compile-time evaluation

Put `static_assert` on size and offsets beside each ABI record. C23 `constexpr` applies to objects, not functions. Prefer it to a macro. Use an X-macro to derive an enum, its count and its name table from one list.

## 5. Failures

Return a `[[nodiscard]]` status and write outputs through pointers, only on success. Declare a required pointer as `T p[static const restrict 1]`, and a buffer as `const size_t len, const uint8_t buf[static const restrict len]`. Compilers then warn about a literal null or a short array. These are promises by the caller, not checks: exported functions still test for null and for the length. Leave out `restrict` when objects may overlap or are shared between threads, and the bound when `len` may be 0. Neither form belongs in a public header, because C++ rejects it. Never report through `errno` alone.

## 6. Control flow

Return early while nothing is owned. Afterwards use one `goto cleanup` path that releases in reverse order. No `setjmp`.

## 7. Arithmetic

Use `ckd_add`, `ckd_sub` and `ckd_mul` for external sizes. Signed overflow is undefined. Unsigned overflow wraps silently, so wrap only counters that are meant to. Small integer types promote to `int`: cast the result back explicitly.

## 8. Allocation and ownership

Check every allocation. Take the size from the pointer, `sizeof *p`, and multiply with `ckd_mul` or use `calloc`. Let the caller supply storage where possible, and report exhaustion as a status. State in the header who frees each pointer and with which function. No variable-length arrays and no `alloca`.

## 9. Data layout and dispatch

Index constant tables with designated initializers by enum. Assert that the table length equals the count.

## 10. Concurrency

Use `<stdatomic.h>` with explicit memory order, and name the partner of each release and acquire. `volatile` does not synchronize. Run TSan.

## 11. Wire formats

Copy bytes with `memcpy` into an object of the right type, then convert the byte order. Never cast a byte pointer to a record: that breaks aliasing and alignment. Do not use bit-fields for a wire format, because the compiler chooses their layout.

## 12. Unsafe boundaries

All C is unsafe. Keep pointer arithmetic and casts in small `static` functions, and state their preconditions in a comment. Put `[[gnu::const]]` or `[[gnu::pure]]` only on functions that truly have no effects: a wrong one is miscompiled silently. Pass a length with every pointer.

## 13. Dependencies

The binding needs the C library only.

## 14. Public APIs

```c
#ifndef H
#define H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct charon_engine charon_engine;
typedef uint32_t charon_status;
#define CHARON_STATUS_OK ((charon_status)0)
#if defined(__cplusplus) || (defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L)
#define CHARON_NODISCARD [[nodiscard]]
#elif defined(__GNUC__)
#define CHARON_NODISCARD __attribute__((warn_unused_result))
#else
#define CHARON_NODISCARD
#endif
CHARON_NODISCARD charon_status charon_engine_close(charon_engine *engine);
#ifdef __cplusplus
}
#endif
#endif
```

Use only what C11 and C++17 share. Prefix every name. Hide all other symbols with `-fvisibility=hidden`. Put a size or version field first in every record that may grow.

## 15. Verification

Compile the header alone in each supported mode. Run tests under ASan with UBSan, and separately under TSan. Fuzz decoders.

## 16. Numerical contracts

Name the unit in the type or field, such as `timeout_ns`. State rounding at each conversion.

## 17. Numerical libraries

None is needed. Use integers for time and sizes.

## 18. Traits

C has none. Provide `init`, `close` and, where it makes sense, `equal` functions with matching names.

## Older versions

| C23 | C17 and C11 |
|---|---|
| `[[nodiscard]]` | `__attribute__((warn_unused_result))` on GCC and Clang |
| `static_assert(x)` | `_Static_assert(x, "message")` |
| `ckd_add` | `__builtin_add_overflow`, or compare with the limit first |
| `enum E : uint32_t` | `typedef uint32_t E` with constants |
| `nullptr`, `= {}` | `NULL`, `= {0}` |
| `constexpr` object | `enum` constant or macro |
