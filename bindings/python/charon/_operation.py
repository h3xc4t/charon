"""Operations and their completions."""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import threading
from concurrent.futures import Future
from typing import TYPE_CHECKING, final

from charon.errors import CharonError, ClosedError, NotFoundError, make

if TYPE_CHECKING:
    from collections.abc import Callable, Generator

    from charon._native import Completion
    from charon._native import Engine as Native

type _Finish = Callable[[Completion], None]
type _Fail = Callable[[Exception], None]


@final
class Pending:
    """The operations of one engine that have not ended, by tag."""

    __slots__ = ("_fail", "_finish", "_lock", "_tags")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._tags = itertools.count()
        self._finish: dict[int, _Finish] = {}
        self._fail: dict[int, _Fail] = {}

    def add(self, finish: _Finish, fail: _Fail | None = None) -> int:
        with self._lock:
            tag = next(self._tags)
            self._finish[tag] = finish
            if fail is not None:
                self._fail[tag] = fail
        return tag

    def find(self, tag: int) -> _Finish:
        with self._lock:
            return self._finish[tag]

    def take(self, tag: int) -> _Finish:
        with self._lock:
            _ = self._fail.pop(tag, None)
            return self._finish.pop(tag)

    def refuse(self, tag: int, error: Exception) -> None:
        """End an operation of a chain that did not start."""
        with self._lock:
            del self._finish[tag]
            fail = self._fail.pop(tag)
        fail(error)


def deliver(native: Native, pending: Pending) -> None:
    """Pass completions on until the engine is closed. This is all that its thread does."""
    with contextlib.suppress(ClosedError):
        while (completion := native.wait(None)) is not None:
            find = pending.find if completion.more else pending.take
            find(completion.tag)(completion)


def stop(native: Native, thread: threading.Thread) -> None:
    native.shutdown()
    # The last reference to an engine may go away in a callback on this very thread.
    if thread is not threading.current_thread():
        thread.join()


@final
class Operation[T]:
    """An accepted operation. Wait for it with `result`, or `await` it."""

    __slots__ = ("_discard", "_future", "_inner", "_number", "_tag")

    def __init__(
        self,
        native: Native,
        pending: Pending,
        submit: Callable[[int], int],
        finish: Callable[[Completion], T],
        discard: Callable[[T], object] | None = None,
    ) -> None:
        future = Future[T]()
        self._discard = discard

        def end(completion: Completion) -> None:
            if completion.outcome != "completed":
                # A canceled operation can still have opened its file, socket or pipe.
                for number in (completion.file, completion.second):
                    if number is not None:
                        with contextlib.suppress(CharonError):
                            native.close(number)
            try:
                future.set_result(checked(completion, finish))
            except BaseException as error:  # noqa: BLE001 - whoever waits gets it
                future.set_exception(error)

        self._inner = native
        self._future = future
        # Before the submission, because the completion may come before it returns.
        self._tag = tag = pending.add(end, future.set_exception)
        try:
            # It is 0 in a chain, whose operations get their numbers later.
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
            if self._number:
                self._inner.cancel(self._number)
            else:
                self._inner.cancel_tag(self._tag)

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
            if self._discard is not None:
                self._future.add_done_callback(self._drop)
            raise
        return self._future.result()

    def _drop(self, future: Future[T]) -> None:
        """Give back a result that nobody will see."""
        if future.exception() is None and self._discard is not None:
            with contextlib.suppress(CharonError):
                _ = self._discard(future.result())


def checked[T](completion: Completion, finish: Callable[[Completion], T]) -> T:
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


@contextlib.contextmanager
def chain(native: Native, pending: Pending) -> Generator[None]:
    """Start what the block submits as one chain when it ends."""

    native.begin_chain()
    try:
        yield
    except BaseException:
        tags, _ = native.end_chain(start=False)
        for tag in tags:
            pending.refuse(tag, make("Canceled", 0))
        raise
    tags, error = native.end_chain(start=True)
    if error is not None:
        for tag in tags:
            pending.refuse(tag, error)
        raise error
