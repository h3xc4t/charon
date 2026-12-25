"""The engine, its files and its operations."""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import threading
import weakref
from concurrent.futures import Future
from pathlib import Path
from typing import TYPE_CHECKING, Literal, Self, final

from charon._native import Completion
from charon._native import Engine as Native
from charon.errors import ClosedError, NotFoundError, make

if TYPE_CHECKING:
    from collections.abc import Buffer, Callable, Generator
    from datetime import timedelta
    from types import TracebackType

type Mode = Literal["read", "write", "create", "truncate", "exclusive"]
type _Finish = Callable[[Completion], None]


@final
class _Pending:
    """The operations of one engine that have not ended, by tag."""

    __slots__ = ("_finish", "_lock", "_tags")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._tags = itertools.count()
        self._finish: dict[int, _Finish] = {}

    def add(self, finish: _Finish) -> int:
        with self._lock:
            tag = next(self._tags)
            self._finish[tag] = finish
        return tag

    def take(self, tag: int) -> _Finish:
        with self._lock:
            return self._finish.pop(tag)


def _deliver(native: Native, pending: _Pending) -> None:
    """Pass completions on until the engine is closed. This is all that its thread does."""
    with contextlib.suppress(ClosedError):
        while (completion := native.wait(None)) is not None:
            pending.take(completion.tag)(completion)


def _stop(native: Native, thread: threading.Thread) -> None:
    native.shutdown()
    # The last reference to an engine may go away in a callback on this very thread.
    if thread is not threading.current_thread():
        thread.join()


@final
class Operation[T]:
    """An accepted operation. Wait for it with `result`, or `await` it."""

    __slots__ = ("_future", "_inner", "_number")

    def __init__(
        self,
        native: Native,
        pending: _Pending,
        submit: Callable[[int], int],
        finish: Callable[[Completion], T],
    ) -> None:
        future = Future[T]()

        def end(completion: Completion) -> None:
            try:
                future.set_result(_checked(completion, finish))
            except BaseException as error:  # noqa: BLE001 - whoever waits gets it
                future.set_exception(error)

        self._inner = native
        self._future = future
        # Before the submission, because the completion may come before it returns.
        tag = pending.add(end)
        try:
            self._number = submit(tag)
        except BaseException:
            _ = pending.take(tag)
            raise

    def result(self, timeout: float | None = None) -> T:
        """Wait for the result. A TimeoutError leaves the operation running."""
        return self._future.result(timeout)

    @property
    def done(self) -> bool:
        return self._future.done()

    def cancel(self) -> None:
        """Ask to stop it. The result then tells what happened: it may have ended first."""
        with contextlib.suppress(NotFoundError, ClosedError):
            self._inner.cancel(self._number)

    def __await__(self) -> Generator[object, None, T]:
        return self._wait().__await__()

    async def _wait(self) -> T:
        loop = asyncio.get_running_loop()
        waiter = loop.create_future()

        def wake() -> None:
            if not waiter.done():
                waiter.set_result(None)

        def wake_from_thread(_future: Future[T]) -> None:
            # The event loop may be closed already.
            with contextlib.suppress(RuntimeError):
                _ = loop.call_soon_threadsafe(wake)

        self._future.add_done_callback(wake_from_thread)
        try:
            await waiter
        except asyncio.CancelledError:
            # The engine keeps the buffers until the operation has ended.
            self.cancel()
            raise
        return self._future.result()


def _checked[T](completion: Completion, finish: Callable[[Completion], T]) -> T:
    if completion.outcome == "completed":
        return finish(completion)
    kind, os_code = completion.error or ("Canceled", 0)
    raise make(
        kind,
        os_code,
        effect=completion.effect,
        transferred=completion.transferred,
        lost=completion.lost,
    )


@final
class File:
    """An open file of one engine. Closing the engine closes it."""

    __slots__ = ("_inner", "_number", "_pending")

    def __init__(self, native: Native, pending: _Pending, number: int) -> None:
        self._inner = native
        self._pending = pending
        self._number = number

    def read(self, size: int, *, offset: int | None = None) -> Operation[bytes]:
        """Read up to `size` bytes. No bytes mean the end of the file.

        Without an offset this uses the file's own position, which Windows refuses for a file
        that has offsets.
        """
        return Operation(
            self._inner,
            self._pending,
            lambda tag: self._inner.read(self._number, offset, size, tag),
            lambda completion: completion.data or b"",
        )

    def write(self, data: Buffer, *, offset: int | None = None) -> Operation[int]:
        """Write a copy of `data`. The result is the number of bytes written, maybe fewer."""
        return Operation(
            self._inner,
            self._pending,
            lambda tag: self._inner.write(self._number, offset, data, tag),
            lambda completion: completion.transferred,
        )

    def close(self) -> None:
        """Close the file. BusyError means that an operation still uses it."""
        self._inner.close(self._number)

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
class Engine:
    """An engine on a thread of its own. Any thread may use it.

    `offload_may_block` allows `offload`, whose functions nothing bounds: one that does not return
    holds a worker, and `close` waits for it.
    """

    def __init__(
        self, *, capacity: int = 256, workers: int = 4, offload_may_block: bool = False
    ) -> None:
        self._inner = Native(capacity, workers, offload_may_block)
        self._pending = _Pending()
        thread = threading.Thread(
            target=_deliver, args=(self._inner, self._pending), name="charon-python", daemon=True
        )
        thread.start()
        # Also when the program ends without closing it.
        self._stop = weakref.finalize(self, _stop, self._inner, thread)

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
