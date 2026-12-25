"""The engine and its operations."""

from __future__ import annotations

import asyncio
import threading
import weakref
from concurrent.futures import Future
from pathlib import Path
from typing import TYPE_CHECKING, Self, final

import charon._native as native
from charon._files import File, metadata, opened, place
from charon._native import Engine as Native
from charon._operation import Operation, Pending, deliver, stop

if TYPE_CHECKING:
    from collections.abc import Buffer, Callable
    from datetime import timedelta
    from types import TracebackType

    from charon._files import AttributeMode, Metadata, Mode, OpenMode, Place


@final
class Engine:
    """An engine on a thread of its own. Any thread may use it.

    `offload_may_block` allows `offload`, whose functions nothing bounds: one that does not return
    holds a worker, and `close` waits for it.
    """

    def __init__(
        self, *, capacity: int = 256, workers: int = 4, offload_may_block: bool = False
    ) -> None:
        self._inner = Native(capacity, workers, offload_may_block)
        self._pending = Pending()
        thread = threading.Thread(
            target=deliver, args=(self._inner, self._pending), name="charon-python", daemon=True
        )
        thread.start()
        # Also when the program ends without closing it.
        self._stop = weakref.finalize(self, stop, self._inner, thread)

    def supports(self, operation: str) -> bool:
        """Whether this engine can run an operation of charon, such as "Read"."""
        return self._inner.supports(operation)

    def open(self, path: Path | str, *modes: Mode) -> File:
        """Open a file, by default for reading. The calling thread waits for the system."""
        wanted = modes or ("read",)
        number = self._inner.open(
            Path(path),
            "read" in wanted,
            "write" in wanted,
            "create" in wanted,
            "truncate" in wanted,
            "exclusive" in wanted,
        )
        return File(self._inner, self._pending, number)

    def open_at(self, path: Place, *modes: Mode | OpenMode) -> Operation[File]:
        """Open a file on the engine, by default for reading.

        A canceled operation closes the file if it was open by then.
        """
        wanted = list(modes or ("read",))
        return Operation(
            self._inner,
            self._pending,
            lambda tag: native.start_open(self._inner, place(path), wanted, tag),
            lambda completion: opened(self._inner, self._pending, completion),
            File.close,
        )

    def _do(self, submit: Callable[[int], int]) -> Operation[None]:
        return Operation(self._inner, self._pending, submit, lambda _: None)

    def metadata(self, path: Place, *, follow: bool = True) -> Operation[Metadata]:
        """Read the metadata of a file, or with `follow=False` of a symbolic link itself."""
        return Operation(
            self._inner,
            self._pending,
            lambda tag: native.metadata(self._inner, place(path), follow, tag),
            metadata,
        )

    def create_directory(self, path: Place) -> Operation[None]:
        """Create a directory."""
        return self._do(lambda tag: native.create_directory(self._inner, place(path), tag))

    def remove_file(self, path: Place) -> Operation[None]:
        """Remove a file, or a symbolic link itself."""
        return self._do(lambda tag: native.remove(self._inner, place(path), False, tag))

    def remove_directory(self, path: Place) -> Operation[None]:
        """Remove an empty directory."""
        return self._do(lambda tag: native.remove(self._inner, place(path), True, tag))

    def rename(self, old: Place, new: Place) -> Operation[None]:
        """Rename a file or directory. It replaces a file that has the new name."""
        return self._do(lambda tag: native.rename(self._inner, place(old), place(new), tag))

    def symlink(self, target: Path | str, link: Place) -> Operation[None]:
        """Create a symbolic link that says `target`."""
        return self._do(lambda tag: native.symlink(self._inner, Path(target), place(link), tag))

    def link(self, old: Place, new: Place, *, follow: bool = True) -> Operation[None]:
        """Give a file another name."""
        return self._do(lambda tag: native.link(self._inner, place(old), place(new), follow, tag))

    def get_attribute(self, path: Path | str, name: str, size: int) -> Operation[bytes]:
        """Read an extended attribute of up to `size` bytes."""
        return Operation(
            self._inner,
            self._pending,
            lambda tag: native.get_attribute(self._inner, None, Path(path), Path(name), size, tag),
            lambda completion: completion.data or b"",
        )

    def set_attribute(
        self, path: Path | str, name: str, value: Buffer, *, mode: AttributeMode = "set"
    ) -> Operation[None]:
        """Write an extended attribute."""
        return self._do(
            lambda tag: native.set_attribute(
                self._inner, None, Path(path), Path(name), value, mode, tag
            )
        )

    def sleep(self, time: timedelta) -> Operation[None]:
        """Finish after `time`."""
        return Operation(
            self._inner,
            self._pending,
            lambda tag: self._inner.sleep(time, tag),
            lambda _: None,
        )

    def offload[T](self, function: Callable[[], T]) -> Operation[T]:
        """Call `function` on a worker. The result is what it returns or raises."""
        returned = Future[T]()

        def call() -> None:
            try:
                returned.set_result(function())
            except BaseException as error:  # noqa: BLE001 - whoever waits gets it
                returned.set_exception(error)

        return Operation(
            self._inner,
            self._pending,
            lambda tag: self._inner.offload(call, tag),
            lambda _: returned.result(),
        )

    def close(self) -> None:
        """Cancel what runs, wait for that, and close the files. A second call does nothing.

        In a coroutine use `async with`, which does not block the event loop.
        """
        _ = self._stop()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        self.close()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        await asyncio.to_thread(self.close)
