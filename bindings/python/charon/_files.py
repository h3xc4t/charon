"""Files and paths."""

from __future__ import annotations

import contextlib
import os
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Literal, NamedTuple, Self, final

import charon._native as native
from charon._operation import Operation
from charon._stream import WINDOW, Stream
from charon.errors import BadDescriptorError, ClosedError, InvalidInputError

if TYPE_CHECKING:
    from collections.abc import Buffer, Iterable, Mapping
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
type Readiness = Literal["read", "priority", "write", "error", "hang up"]
type FileKind = Literal[
    "file", "directory", "symlink", "fifo", "socket", "character device", "block device", "other"
]

_READY: dict[Readiness, int] = {
    "read": 1,
    "priority": 2,
    "write": 4,
    "error": 8,
    "hang up": 16,
}
_MODES: dict[str, int] = {
    "read": 1 << 0,
    "write": 1 << 1,
    "create": 1 << 2,
    "truncate": 1 << 3,
    "exclusive": 1 << 4,
    "direct": 1 << 5,
    "sequential": 1 << 6,
    "random": 1 << 7,
    "same file system": 1 << 8,
    "no magic links": 1 << 9,
    "no symlinks": 1 << 10,
    "beneath": 1 << 11,
    "in root": 1 << 12,
}
_STEPS: dict[str, int] = {"wait before": 1, "write": 2, "wait after": 4}
_ALLOCATIONS: dict[str, int] = {"reserve": 0, "reserve keep size": 1, "punch hole": 2, "zero": 3}
_ADVICE: dict[str, int] = {
    "normal": 0,
    "random": 1,
    "sequential": 2,
    "will need": 3,
    "dont need": 4,
    "no reuse": 5,
}
_ATTRIBUTE_MODES: dict[str, int] = {"set": 0, "create": 1, "replace": 2}


def number_of[Name: str](numbers: Mapping[Name, int], name: Name) -> int:
    number = numbers.get(name)
    if number is None:
        raise InvalidInputError
    return number


def flags_of[Name: str](numbers: Mapping[Name, int], names: Iterable[Name]) -> int:
    flags = 0
    for name in names:
        flags |= number_of(numbers, name)
    return flags


def modes(names: Iterable[str]) -> int:
    return flags_of(_MODES, names)


def attribute_mode(name: str) -> int:
    return number_of(_ATTRIBUTE_MODES, name)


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


def place(path: Place) -> tuple[int, bytes]:
    """The number of the directory where a path starts, or 0, and the path."""
    if isinstance(path, At):
        return path.directory.number, os.fsencode(path.path)
    return 0, os.fsencode(path)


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


class Alignment(NamedTuple):
    """What a file that was opened with `"direct"` needs. The library aligns the memory itself."""

    offset: int
    """Divides each offset."""
    size: int
    """Divides the size of each part."""
    limit: int | None
    """The most bytes of one operation."""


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

    def _do(
        self,
        name: str,
        *,
        offset: int = 0,
        size: int = 0,
        flags: int = 0,
    ) -> Operation[None]:
        return Operation(
            self._inner,
            self._pending,
            lambda tag: native.start(
                self._inner,
                name,
                tag,
                file=self.number,
                offset=offset,
                size=size,
                flags=flags,
            ),
            lambda _: None,
        )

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

    def read_stream(self) -> Stream[bytes]:
        """Read a pipe or a device until its end. It needs the setting `stream_buffers`."""
        return Stream(
            self._inner,
            self._pending,
            lambda tag: native.start(
                self._inner, "read_stream", tag, file=self.number, size=WINDOW
            ),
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

    def read_vectored(self, *sizes: int, offset: int | None = None) -> Operation[list[bytes]]:
        """Read into parts of these sizes, filled from first to last.

        There are 1 to 16 of them, none of them 0. The parts after the end of the file are empty.
        """
        return Operation(
            self._inner,
            self._pending,
            lambda tag: self._inner.read_vectored(self.number, offset, list(sizes), tag),
            lambda completion: completion.parts or [],
        )

    def write_vectored(self, *parts: Buffer, offset: int | None = None) -> Operation[int]:
        """Write a copy of 1 to 16 parts, none of them empty, from first to last.

        The result is the number of bytes written, maybe fewer.
        """
        return Operation(
            self._inner,
            self._pending,
            lambda tag: self._inner.write_vectored(self.number, offset, list(parts), tag),
            lambda completion: completion.transferred,
        )

    def copy_range(
        self,
        source: File,
        size: int,
        *,
        source_offset: int | None = None,
        offset: int | None = None,
    ) -> Operation[int]:
        """Copy up to `size` bytes from another file of the same engine inside the system.

        The result is how many. 0 is the end of that file. Linux and FreeBSD only.
        """
        if source._inner is not self._inner:
            raise InvalidInputError
        return Operation(
            self._inner,
            self._pending,
            lambda tag: self._inner.copy_range(
                source.number, source_offset, self.number, offset, size, tag
            ),
            lambda completion: completion.transferred,
        )

    def splice(
        self,
        source: File,
        size: int,
        *,
        source_offset: int | None = None,
        offset: int | None = None,
    ) -> Operation[int]:
        """Move up to `size` bytes from another file of the same engine inside the system.

        The result is how many. 0 is the end of the input. One of the two is a pipe, which has no
        offset. It waits while the input is empty or the output is full. Linux only.
        """
        if source._inner is not self._inner:
            raise InvalidInputError
        return Operation(
            self._inner,
            self._pending,
            lambda tag: self._inner.splice(
                source.number, source_offset, self.number, offset, size, tag
            ),
            lambda completion: completion.transferred,
        )

    def transfer(
        self,
        source: File,
        size: int,
        *,
        source_offset: int | None = None,
        offset: int | None = None,
    ) -> Operation[int]:
        """Move up to `size` bytes from another file of the same engine.

        Each of the two is a file, a pipe, a stream socket or a device. If the system cannot move
        the bytes itself, they go through a buffer of the engine, at most 16 KiB of them at a time.
        A file needs an offset and must not be open for direct I/O. A pipe, a socket or a device has
        no offset. The result is how many bytes were moved. 0 is the end of the input. If it is
        canceled or fails, bytes that it took from a pipe, a socket or a device can be lost.
        """
        if source._inner is not self._inner:
            raise InvalidInputError
        return Operation(
            self._inner,
            self._pending,
            lambda tag: self._inner.transfer(
                source.number, source_offset, self.number, offset, size, tag
            ),
            lambda completion: completion.transferred,
        )

    def tee(self, source: File, size: int) -> Operation[int]:
        """Copy up to `size` bytes from one pipe to this one. They stay in the first.

        Otherwise it is like `splice`.
        """
        if source._inner is not self._inner:
            raise InvalidInputError
        return Operation(
            self._inner,
            self._pending,
            lambda tag: self._inner.tee(source.number, self.number, size, tag),
            lambda completion: completion.transferred,
        )

    def direct_alignment(self) -> Alignment | None:
        """What direct I/O on the file needs, or `None` if it was opened without `"direct"`."""
        offset, size, limit = self._inner.direct_alignment(self.number)
        return Alignment(offset, size, limit or None) if offset else None

    def poll(self, *interest: Readiness) -> Operation[frozenset[Readiness]]:
        """Wait until a socket, pipe or device is ready for one of these, and tell what holds.

        `"error"` and `"hang up"` are only in results.
        """
        flags = flags_of(_READY, interest)
        return Operation(
            self._inner,
            self._pending,
            lambda tag: native.start(self._inner, "poll", tag, file=self.number, flags=flags),
            lambda completion: frozenset(
                name for name, flag in _READY.items() if (completion.value or 0) & flag
            ),
        )

    def sync(self, *, data_only: bool = False) -> Operation[None]:
        """Write the file through to storage.

        With `data_only`, metadata that reading the data does not need may stay behind.
        """
        return self._do("sync", flags=int(data_only))

    def sync_range(self, *steps: SyncStep, offset: int = 0, size: int = 0) -> Operation[None]:
        """Write a range to storage, up to the end if `size` is 0.

        It covers no metadata, so the data may not survive a power failure.
        """
        return self._do("sync_range", offset=offset, size=size, flags=flags_of(_STEPS, steps))

    def allocate(self, offset: int, size: int, how: Allocation = "reserve") -> Operation[None]:
        """Reserve, release or zero the space of a range."""
        return self._do("allocate", offset=offset, size=size, flags=number_of(_ALLOCATIONS, how))

    def truncate(self, size: int) -> Operation[None]:
        """Set the length. What is added reads as zeros."""
        return self._do("truncate", size=size)

    def advise(self, advice: Advice, *, offset: int = 0, size: int = 0) -> Operation[None]:
        """Tell the system how a range will be used, up to the end if `size` is 0."""
        return self._do("advise", offset=offset, size=size, flags=number_of(_ADVICE, advice))

    def lock(
        self, *, offset: int = 0, size: int = 0, shared: bool = False, wait: bool = True
    ) -> Operation[None]:
        """Lock a range, or the whole file without one.

        `wait=False` raises WouldBlockError if another holds the lock. It ends with `unlock` or
        when the file is closed.
        """
        flags = (1 if shared else 0) | (0 if wait else 2)
        return self._do("lock", offset=offset, size=size, flags=flags)

    def unlock(self, *, offset: int = 0, size: int = 0) -> Operation[None]:
        """Release a lock, given as for `lock`."""
        return self._do("unlock", offset=offset, size=size)

    def get_attribute(self, name: str, size: int) -> Operation[bytes]:
        """Read an extended attribute of up to `size` bytes."""
        return Operation(
            self._inner,
            self._pending,
            lambda tag: native.start(
                self._inner,
                "get_attribute",
                tag,
                file=self.number,
                second=os.fsencode(name),
                size=size,
            ),
            lambda completion: completion.data or b"",
        )

    def set_attribute(
        self, name: str, value: Buffer, *, mode: AttributeMode = "set"
    ) -> Operation[None]:
        """Write an extended attribute."""
        data = memoryview(value).tobytes()
        flags = attribute_mode(mode)
        return Operation(
            self._inner,
            self._pending,
            lambda tag: native.start(
                self._inner,
                "set_attribute",
                tag,
                file=self.number,
                second=os.fsencode(name),
                flags=flags,
                data=data,
            ),
            lambda _: None,
        )

    def close(self) -> None:
        """Close the file. BusyError means that an operation still uses it."""
        self._inner.close(self.number)

    def close_async(self) -> Operation[None]:
        """Close the file on the engine, which reports what the system says only then."""
        return self._do("close")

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


@final
class Pipe:
    """The ends of a pipe: `reader` and `writer`. Closing the engine closes them.

    On Windows reading and writing them needs the quirk `"pool_may_wait"`.
    """

    __slots__ = ("reader", "writer")

    def __init__(self, reader: File, writer: File) -> None:
        self.reader = reader
        self.writer = writer

    def close(self) -> None:
        """Close the ends that are still open. BusyError means that an operation uses one."""
        try:
            with contextlib.suppress(BadDescriptorError):
                self.reader.close()
        finally:
            with contextlib.suppress(BadDescriptorError):
                self.writer.close()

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


def create_pipe(inner: native.Engine, pending: Pending) -> Operation[Pipe]:
    def finish(completion: native.Completion) -> Pipe:
        if completion.file is None or completion.second is None:
            message = "no pipe"
            raise AssertionError(message)
        ends = (File(inner, pending, number) for number in (completion.file, completion.second))
        return Pipe(*ends)

    return Operation(
        inner, pending, lambda tag: native.start(inner, "pipe", tag), finish, Pipe.close
    )
