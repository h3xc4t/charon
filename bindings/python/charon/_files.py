"""Files and paths."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Literal, Self, final

import charon._native as native
from charon._operation import Operation
from charon.errors import ClosedError

if TYPE_CHECKING:
    from collections.abc import Buffer, Callable
    from types import TracebackType

    from charon._operation import Pending

type Mode = Literal["read", "write", "create", "truncate", "exclusive"]
type OpenMode = Literal[
    "direct",
    "sequential",
    "random",
    "same file system",
    "no magic links",
    "no symlinks",
    "beneath",
    "in root",
]
"""Further modes of `Engine.open_at`."""
type SyncStep = Literal["wait before", "write", "wait after"]
type Allocation = Literal["reserve", "reserve keep size", "punch hole", "zero"]
type Advice = Literal["normal", "random", "sequential", "will need", "dont need", "no reuse"]
type AttributeMode = Literal["set", "create", "replace"]
type FileKind = Literal[
    "file", "directory", "symlink", "fifo", "socket", "character device", "block device", "other"
]

_STEPS = {"wait before": 1, "write": 2, "wait after": 4}


@final
@dataclass(frozen=True, slots=True)
class At:
    """A path that starts at an open directory."""

    directory: File
    path: Path | str


type Place = Path | str | At


@final
@dataclass(frozen=True, slots=True)
class Metadata:
    """What the system told about a file. What it did not tell is `None`."""

    kind: FileKind | None
    permissions: int | None
    size: int | None
    links: int | None
    inode: int | None
    modified_ns: int | None
    """The last change of the content, in nanoseconds since 1970."""


def place(path: Place) -> tuple[int | None, Path]:
    if isinstance(path, At):
        return path.directory.number, Path(path.path)
    return None, Path(path)


def metadata(completion: native.Completion) -> Metadata:
    found = completion.metadata
    if found is None:
        message = "no metadata"
        raise AssertionError(message)
    modified = found.modified
    return Metadata(
        found.kind,
        found.permissions,
        found.size,
        found.links,
        found.inode,
        None if modified is None else modified[0] * 10**9 + modified[1],
    )


def opened(inner: native.Engine, pending: Pending, completion: native.Completion) -> File:
    if completion.file is None:
        message = "no file"
        raise AssertionError(message)
    return File(inner, pending, completion.file)


@final
class File:
    """An open file or directory of one engine. Closing the engine closes it."""

    __slots__ = ("_inner", "_pending", "number")

    def __init__(self, inner: native.Engine, pending: Pending, number: int) -> None:
        self._inner = inner
        self._pending = pending
        self.number = number

    def at(self, path: Path | str) -> At:
        """A path that starts at this directory."""
        return At(self, path)

    def _do(self, submit: Callable[[int], int]) -> Operation[None]:
        return Operation(self._inner, self._pending, submit, lambda _: None)

    def read(self, size: int, *, offset: int | None = None) -> Operation[bytes]:
        """Read up to `size` bytes. No bytes mean the end of the file.

        Without an offset this uses the file's own position, which Windows refuses for a file
        that has offsets.
        """
        return Operation(
            self._inner,
            self._pending,
            lambda tag: self._inner.read(self.number, offset, size, tag),
            lambda completion: completion.data or b"",
        )

    def write(self, data: Buffer, *, offset: int | None = None) -> Operation[int]:
        """Write a copy of `data`. The result is the number of bytes written, maybe fewer."""
        return Operation(
            self._inner,
            self._pending,
            lambda tag: self._inner.write(self.number, offset, data, tag),
            lambda completion: completion.transferred,
        )

    def sync(self, *, data_only: bool = False) -> Operation[None]:
        """Write the file through to storage.

        With `data_only`, metadata that reading the data does not need may stay behind.
        """
        return self._do(lambda tag: native.sync(self._inner, self.number, data_only, tag))

    def sync_range(self, *steps: SyncStep, offset: int = 0, size: int = 0) -> Operation[None]:
        """Write a range to storage, up to the end if `size` is 0.

        It covers no metadata, so the data may not survive a power failure.
        """
        bits = sum(_STEPS[step] for step in set(steps))
        return self._do(
            lambda tag: native.sync_range(self._inner, self.number, offset, size, bits, tag)
        )

    def allocate(self, offset: int, size: int, how: Allocation = "reserve") -> Operation[None]:
        """Reserve, release or zero the space of a range."""
        return self._do(
            lambda tag: native.allocate(self._inner, self.number, offset, size, how, tag)
        )

    def truncate(self, size: int) -> Operation[None]:
        """Set the length. What is added reads as zeros."""
        return self._do(lambda tag: native.truncate(self._inner, self.number, size, tag))

    def advise(self, advice: Advice, *, offset: int = 0, size: int = 0) -> Operation[None]:
        """Tell the system how a range will be used, up to the end if `size` is 0."""
        return self._do(
            lambda tag: native.advise(self._inner, self.number, offset, size, advice, tag)
        )

    def lock(
        self, *, offset: int = 0, size: int | None = None, shared: bool = False, wait: bool = True
    ) -> Operation[None]:
        """Lock a range, or the whole file without a `size`.

        `wait=False` raises WouldBlockError if another holds the lock. It ends with `unlock` or
        when the file is closed.
        """
        return self._do(
            lambda tag: native.lock(self._inner, self.number, offset, size, shared, wait, tag)
        )

    def unlock(self, *, offset: int = 0, size: int | None = None) -> Operation[None]:
        """Release a lock, given as for `lock`."""
        return self._do(lambda tag: native.unlock(self._inner, self.number, offset, size, tag))

    def get_attribute(self, name: str, size: int) -> Operation[bytes]:
        """Read an extended attribute of up to `size` bytes."""
        return Operation(
            self._inner,
            self._pending,
            lambda tag: native.get_attribute(self._inner, self.number, None, Path(name), size, tag),
            lambda completion: completion.data or b"",
        )

    def set_attribute(
        self, name: str, value: Buffer, *, mode: AttributeMode = "set"
    ) -> Operation[None]:
        """Write an extended attribute."""
        return self._do(
            lambda tag: native.set_attribute(
                self._inner, self.number, None, Path(name), value, mode, tag
            )
        )

    def close(self) -> None:
        """Close the file. BusyError means that an operation still uses it."""
        self._inner.close(self.number)

    def close_async(self) -> Operation[None]:
        """Close the file on the engine, which reports what the system says only then."""
        return self._do(lambda tag: native.start_close(self._inner, self.number, tag))

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        with contextlib.suppress(ClosedError):
            self.close()
