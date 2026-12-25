"""Reserved address space."""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal, final

import charon._native as native
from charon._files import number_of
from charon._operation import Operation
from charon.errors import InvalidInputError

if TYPE_CHECKING:
    from collections.abc import Buffer

    from charon._files import File
    from charon._operation import Pending

type MemoryAdvice = Literal[
    "will need",
    "do not need",
    "cold",
    "page out",
    "populate to read",
    "populate to write",
    "huge pages",
    "no huge pages",
]

_ADVICE: dict[MemoryAdvice, int] = {
    "will need": 1,
    "do not need": 2,
    "cold": 3,
    "page out": 4,
    "populate to read": 5,
    "populate to write": 6,
    "huge pages": 7,
    "no huge pages": 8,
}
_CURRENT_POSITION = 2**64 - 1


def _nothing(_: native.Completion) -> None:
    return None


def _count(completion: native.Completion) -> int:
    return completion.transferred


@final
class Memory:
    """Address space that `Engine.reserve` reserved, in granules of one size.

    A granule is a buffer that the engine keeps. While an operation uses it, others raise BusyError.
    The address space stays until the engine is closed.
    """

    __slots__ = ("_inner", "_number", "_pending")

    def __init__(self, inner: native.Engine, pending: Pending, number: int) -> None:
        self._inner = inner
        self._pending = pending
        self._number = number

    def _own(self, file: File) -> int:
        if file._inner is not self._inner:  # noqa: SLF001  # pyright: ignore[reportPrivateUsage]
            raise InvalidInputError
        return file.number

    def _change(
        self, name: str, first: int, count: int, file: int = 0, offset: int = 0
    ) -> Operation[None]:
        return Operation(
            self._inner,
            self._pending,
            lambda tag: native.start(
                self._inner,
                name,
                tag,
                file=file,
                directory=self._number,
                offset=offset,
                size=count,
                flags=first,
            ),
            _nothing,
        )

    def commit(self, first: int, count: int = 1) -> Operation[None]:
        """Put memory behind granules that have nothing behind them. It reads as zero.

        Except on Linux and Windows this needs the quirk `lazy_commit`.
        """
        return self._change("commit", first, count)

    def decommit(self, first: int, count: int = 1) -> Operation[None]:
        """Take the memory of granules away. Their bytes are lost.

        Except on Linux and Windows this needs the quirk `decommit_may_lose_granules`.
        """
        return self._change("decommit", first, count)

    def map(self, file: File, offset: int, first: int, count: int = 1) -> Operation[None]:
        """Map a file into granules that were reserved with `files`.

        What is read into them changes the file, which is open to read and write. The offset is a
        multiple of the size of a page, and of 65536 on Windows. Except on Linux and Windows this
        needs the quirk `map_may_lose_granules`.
        """
        return self._change("map", first, count, self._own(file), offset)

    def unmap(self, first: int, count: int = 1) -> Operation[None]:
        """Take a file out of granules. The quirk is that of `map`."""
        return self._change("unmap", first, count)

    def advise(self, granule: int, advice: MemoryAdvice) -> Operation[None]:
        """Tell the system how a granule will be used.

        After `"do not need"` it reads as zero. macOS and the BSDs have only `"will need"`.
        """
        return self._change("advise_memory", granule, number_of(_ADVICE, advice))

    def write(self, granule: int, data: Buffer) -> Operation[int]:
        """Copy bytes to the start of a granule that has memory. The result is how many."""
        copied = bytes(data)
        return Operation(
            self._inner,
            self._pending,
            lambda tag: native.start(
                self._inner,
                "write_memory",
                tag,
                directory=self._number,
                flags=granule,
                data=copied,
            ),
            _count,
        )

    def read(self, granule: int, size: int) -> Operation[bytes]:
        """Copy the first bytes of a granule that has memory."""
        return Operation(
            self._inner,
            self._pending,
            lambda tag: native.start(
                self._inner,
                "read_memory",
                tag,
                directory=self._number,
                size=size,
                flags=granule,
            ),
            lambda completion: completion.data or b"",
        )

    def read_file(self, granule: int, file: File, offset: int | None = None) -> Operation[int]:
        """Read from a file into a granule, at most until the end of the granule.

        The result is how many bytes. 0 is the end of the file.
        """
        return self._move("read_to_memory", granule, 0, file, offset)

    def write_file(
        self, granule: int, size: int, file: File, offset: int | None = None
    ) -> Operation[int]:
        """Write the first bytes of a granule to a file. The result is how many, maybe fewer."""
        return self._move("write_from_memory", granule, size, file, offset)

    def _move(
        self, name: str, granule: int, size: int, file: File, offset: int | None
    ) -> Operation[int]:
        number = self._own(file)
        return Operation(
            self._inner,
            self._pending,
            lambda tag: native.start(
                self._inner,
                name,
                tag,
                file=number,
                directory=self._number,
                offset=_CURRENT_POSITION if offset is None else offset,
                size=size,
                flags=granule,
            ),
            _count,
        )
