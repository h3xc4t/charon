# Python guidelines

Write for 3.15 and keep 3.12 working, the version most used. The interpreter ignores annotations, so every type rule below depends on a checker in CI. Read this with the [shared rules](README.md).

## 1. Enforcement

| Level | Use |
|---|---|
| Types | `NewType`, frozen dataclasses, unions, `assert_never`, checked by mypy and basedpyright |
| Compile-time evaluation | None. Check constants at import |
| Lint | Ruff with all rules, minus a listed few |
| Proof | CrossHair for pure functions |
| Test | pytest with warnings as errors, Hypothesis |
| Debug assertion | `assert`, removed by `-O` |
| Runtime error | A typed exception |

Run both checkers. They find different mistakes: basedpyright reports an ignored result, mypy does not.

## 2. Project baseline

```toml
[tool.ruff]
target-version = "py315"
line-length = 100

[tool.ruff.lint]
select = ["ALL"]
ignore = [
    "COM812", "ISC001", # conflict with the formatter
    "CPY", "D",         # the license and the docs live elsewhere
    "EM", "TRY003",     # a message belongs beside the raise
]

[tool.ruff.lint.flake8-type-checking]
strict = true

[tool.ruff.lint.flake8-tidy-imports.banned-api]
"os.path".msg = "Use pathlib."
"typing.Any".msg = "Use object and narrow it."

[tool.mypy]
python_version = "3.15"
strict = true
warn_unreachable = true
disallow_any_explicit = true
enable_error_code = [
    "exhaustive-match", "explicit-override", "ignore-without-code", "mutable-override",
    "possibly-undefined", "redundant-expr", "truthy-bool", "unused-awaitable", "deprecated",
]

[tool.basedpyright]
pythonVersion = "3.15"
typeCheckingMode = "all"
failOnWarnings = true
```

basedpyright runs at `all`, above `strict`. Format with `ruff format`. A `# type: ignore` or `# noqa` names its code. Both checkers report one that is no longer needed. This configuration is for code on 3.15. While 3.12 is supported, set `requires-python`, `target-version` and both Python versions to 3.12, and use the replacements under [older versions](#older-versions).

## 3. Types and state

```python
import struct
from dataclasses import dataclass
from enum import Enum
from typing import Final, NewType, Self, assert_never, final

FileOffset = NewType("FileOffset", int)
ByteCount = NewType("ByteCount", int)

U64_MAX: Final = 2**64 - 1
READ_ARGS: Final = struct.Struct("=QII")
READ_ARGS_SIZE: Final = 16
if READ_ARGS.size != READ_ARGS_SIZE:
    raise ImportError("READ_ARGS must match charon.h")


@final
@dataclass(frozen=True, slots=True, kw_only=True)
class Completed:
    transferred: ByteCount


@final
@dataclass(frozen=True, slots=True, kw_only=True)
class Cancelled:
    partial: ByteCount


@final
@dataclass(frozen=True, slots=True, kw_only=True)
class Failed:
    raw_os_error: int


type Outcome = Completed | Cancelled | Failed


def transferred(outcome: Outcome) -> ByteCount:
    match outcome:
        case Completed(transferred=count) | Cancelled(partial=count):
            return count
        case Failed():
            return ByteCount(0)
        case _:
            assert_never(outcome)


def read_end(offset: FileOffset, length: ByteCount) -> FileOffset:
    end: Final = offset + length
    if not 0 <= end <= U64_MAX:
        raise OverflowError(f"read ends at {end}, past the u64 range")
    return FileOffset(end)


class State(Enum):
    OPEN = "open"
    CLOSED = "closed"


@final
class Engine:
    __slots__ = ("_state",)

    def __init__(self) -> None:
        self._state = State.OPEN

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        self._state = State.CLOSED


LIMITS: Final = frozendict({"operations": 256, "buffers": 64})  # pyright: ignore[reportCallIssue]
```

- Annotate every parameter, result, constant and attribute. Mark each name that is not reassigned `Final`.
- Never use `Any`. Take `object` and narrow it with `isinstance`, `match` or `TypeIs`. A `cast` has a comment that justifies it.
- Take read-only types (`Sequence`, `Mapping`, `Iterable`) and return immutable ones (`tuple`, `frozenset`, `frozendict`, frozen dataclasses).
- Change a record with `copy.replace`. No mutable default arguments, no `global`, no changes to arguments.
- Describe JSON with `TypedDict`, `closed=True` and `ReadOnly`, and check it once where it enters.
- `NewType` keeps units apart for the checker and costs one call at run time.
- End each `match` over a union with `assert_never`.
- No checker follows open and closed states. Keep the state in the object, check it in each method and test the refusal.
- basedpyright 1.40.3 does not know the `frozendict` constructor. Keep that one ignore in one helper. basedpyright reports it once the constructor is known.
- Use `Enum` for closed sets and `Literal` only at interfaces.

## 4. Compile-time evaluation

Check `struct` sizes and tables when the module is imported, and raise `ImportError`. Do not use `assert` for it. Mark constants `Final`.

## 5. Failures

Raise one exception class per kind of failure, with the raw OS code as an attribute. Never catch `BaseException` without raising it again. Return partial progress as a value. Keep the origin with `raise ... from error`.

## 6. Control flow

Use `with` for everything that must be closed. Return early. Never `return`, `break` or `continue` inside `finally`: it hides the exception. Prefer comprehensions and generators to loops that append.

## 7. Arithmetic

`int` never overflows, so a value can be too large for the ABI. Check the range before each call. `struct.pack` raises for a value out of range, but `ctypes` integers truncate it silently.

## 8. Allocation and ownership

Take any object with the buffer protocol as input, and hold its buffer until the copy is done. Return `bytes`, or a read-only `memoryview` of memory that the binding owns. Use `slots=True` for small records.

## 9. Data layout and dispatch

Use `match` for behavior and a constant `frozendict` for data. Test that a table covers its whole enum.

## 10. Concurrency

Do not rely on the global interpreter lock: free-threaded builds have none. Re-raise `asyncio.CancelledError` after requesting an engine cancel. Deliver completions with `loop.call_soon_threadsafe`. Use `asyncio.TaskGroup` and `asyncio.timeout`, and keep a reference to every task. Never block the event loop: use `asyncio.to_thread`.

## 11. Wire formats

Decode with a `struct.Struct` whose format states the byte order. Check the length first, then the meaning. Convert to a frozen dataclass at once.

## 12. Unsafe boundaries

The native module is the only unsafe part. Do not use `ctypes`, `eval`, `pickle` or `shell=True` in the package. Release the interpreter around waits.

## 13. Dependencies

Ship no runtime dependencies. Lock development tools. Pin and hash them in CI.

## 14. Public APIs

Ship `py.typed` and a stub for the native module, and compare the two with `stubtest`. List the public names in `__all__`. Use keyword-only arguments for options. Mark an override with `@override` and an old name with `@warnings.deprecated`. Log through `logging`, never `print`.

## 15. Verification

Run pytest with `-W error` and `-X dev`. Test on 3.12, 3.15 and the free-threaded build. Keep misuse examples in a file of expected `type: ignore` comments.

## 16. Numerical contracts

Pass time as integer nanoseconds. Accept `float` seconds only where the standard library does, and round up.

## 17. Numerical libraries

None is needed. Accept NumPy arrays through the buffer protocol.

## 18. Traits

Use `Protocol` for what callers implement, and `@final` for the rest. A frozen dataclass has equality and a hash. Owners have neither copy nor pickle support: raise `TypeError` in `__reduce__`.

## Older versions

| Newer | On 3.12 |
|---|---|
| `frozendict` (3.15) | `types.MappingProxyType` over a private `dict` |
| `lazy import` (3.15) | An import inside the function |
| Deferred annotations (3.14) | Quote forward references |

On 3.11, also replace `type X = ...` with `TypeAlias`, and `def f[T]` with `TypeVar`.
