"""Operations that give several items."""

from __future__ import annotations

import asyncio
import contextlib
import threading
import weakref
from collections import deque
from typing import TYPE_CHECKING, Self, final

from charon._operation import checked
from charon.errors import CharonError, ClosedError, NotFoundError

if TYPE_CHECKING:
    from collections.abc import Callable
    from types import TracebackType

    from charon._native import Completion
    from charon._native import Engine as Native
    from charon._operation import Pending

# How many items wait for the program before the engine stops the stream.
WINDOW = 16


@final
class _Items:
    """What a stream gave and nobody has taken. The engine's thread fills it."""

    __slots__ = ("_abandoned", "_changed", "_items", "_native", "_number", "_taken", "_wake")

    def __init__(self, native: Native) -> None:
        self._native = native
        self._number: int | None = None
        self._changed = threading.Condition()
        self._items: deque[Completion] = deque()
        self._wake: list[Callable[[], None]] = []
        self._abandoned = False
        self._taken = 0

    def start(self, number: int) -> None:
        self._number = number

    def give(self, completion: Completion) -> None:
        with self._changed:
            dropped = self._abandoned and completion.more
            if not dropped:
                self._items.append(completion)
            self._changed.notify_all()
            wake, self._wake = self._wake, []
        if dropped:
            self._drop(completion)
        for call in wake:
            call()

    def _drop(self, completion: Completion) -> None:
        if completion.file is not None:
            with contextlib.suppress(CharonError):
                self._native.close(completion.file)

    def take(self) -> Completion | None:
        """Take an item, or the end, which stays."""
        with self._changed:
            if not self._items:
                return None
            if not self._items[0].more:
                return self._items[0]
            item = self._items.popleft()
            self._taken += 1
            credit = self._taken if self._taken == WINDOW // 2 else 0
            self._taken -= credit
        if credit and self._number is not None:
            with contextlib.suppress(NotFoundError, ClosedError):
                self._native.stream_credit(self._number, credit)
        return item

    def wait(self) -> None:
        with self._changed:
            _ = self._changed.wait_for(lambda: self._items)

    def call_when_some(self, wake: Callable[[], None]) -> None:
        with self._changed:
            if not self._items:
                self._wake.append(wake)
                return
        wake()

    def cancel(self) -> None:
        if self._number is not None:
            with contextlib.suppress(NotFoundError, ClosedError):
                self._native.cancel(self._number)

    def abandon(self) -> None:
        """End the stream and drop its items, also those that still come."""
        with self._changed:
            self._abandoned = True
            dropped = [item for item in self._items if item.more]
            ended = [item for item in self._items if not item.more]
            self._items = deque(ended)
        for item in dropped:
            self._drop(item)
        if not ended:
            self.cancel()


@final
class Stream[T]:
    """An operation that gives items until it ends. Use it in `with` and `for`, or both `async`.

    A program that takes no items stops the stream for a while, so few wait in memory. Leaving the
    `with` block ends the operation. Items that nobody took are then lost, and sockets among them
    are closed.
    """

    def __init__(
        self,
        native: Native,
        pending: Pending,
        submit: Callable[[int], int],
        item: Callable[[Completion], T],
    ) -> None:
        self._item = item
        self._items = _Items(native)
        self._ended = False
        # Before the submission, because the first item may come before it returns.
        tag = pending.add(self._items.give)
        try:
            self._items.start(submit(tag))
        except BaseException:
            _ = pending.take(tag)
            raise
        # Also when the program drops the stream without closing it.
        self._abandon = weakref.finalize(self, self._items.abandon)

    def cancel(self) -> None:
        """Ask to end it. It still gives what has arrived, and then raises CanceledError."""
        self._items.cancel()

    def _next(self) -> T | None:
        """Give an item, or nothing at the end. The caller has waited."""
        completion = self._items.take()
        if completion is None:
            message = "no item"
            raise AssertionError(message)
        if completion.more:
            return self._item(completion)
        self._ended = True
        checked(completion, lambda _: None)
        return None

    def __iter__(self) -> Self:
        return self

    def __next__(self) -> T:
        if not self._ended:
            self._items.wait()
            item = self._next()
            if item is not None:
                return item
        raise StopIteration

    def __aiter__(self) -> Self:
        return self

    async def __anext__(self) -> T:
        if not self._ended:
            await self._wait()
            item = self._next()
            if item is not None:
                return item
        raise StopAsyncIteration

    async def _wait(self) -> None:
        loop = asyncio.get_running_loop()
        waiter = loop.create_future()

        def wake() -> None:
            if not waiter.done():
                waiter.set_result(None)

        def wake_from_thread() -> None:
            # The event loop may be closed already.
            with contextlib.suppress(RuntimeError):
                _ = loop.call_soon_threadsafe(wake)

        self._items.call_when_some(wake_from_thread)
        await waiter

    def close(self) -> None:
        """End it and wait for that. A second call does nothing."""
        self._ended = True
        _ = self._abandon()
        self._items.wait()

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
        self._ended = True
        _ = self._abandon()
        await self._wait()
