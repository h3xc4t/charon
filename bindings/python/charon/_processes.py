"""Child processes."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal, TypedDict, final

import charon._native as native
from charon._files import number_of
from charon._operation import Operation
from charon.errors import InvalidInputError

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping
    from pathlib import Path

    from charon._files import File
    from charon._operation import Pending

type Signal = Literal[
    "kill",
    "hangup",
    "interrupt",
    "quit",
    "terminate",
    "user 1",
    "user 2",
    "pipe",
    "alarm",
    "virtual alarm",
    "profile",
    "child",
    "continue",
    "terminal stop",
    "terminal input",
    "terminal output",
    "window change",
    "urgent",
    "io",
    "cpu limit",
]

SIGNALS: dict[Signal, int] = {
    "kill": 1,
    "hangup": 2,
    "interrupt": 3,
    "quit": 4,
    "terminate": 5,
    "user 1": 6,
    "user 2": 7,
    "pipe": 8,
    "alarm": 9,
    "virtual alarm": 10,
    "profile": 11,
    "child": 12,
    "continue": 13,
    "terminal stop": 14,
    "terminal input": 15,
    "terminal output": 16,
    "window change": 17,
    "urgent": 18,
    "io": 19,
    "cpu limit": 20,
}


class Spawning(TypedDict, total=False):
    """What `Engine.spawn` gives a child."""

    environment: Mapping[str, str]
    inherit_environment: bool
    """Give the child the variables of this process too."""
    directory: Path | str
    stdin: File | None
    stdout: File | None
    stderr: File | None


@final
@dataclass(frozen=True, slots=True)
class Exit:
    """How a child process ended. One of the two is `None`."""

    code: int | None
    signal: int | None
    """The system's number of the signal that ended it."""


@final
class Child:
    """A child process. Call `wait` or `release` once for each, or it stays a zombie on Unix."""

    __slots__ = ("_inner", "_pending", "number", "pid")

    def __init__(self, inner: native.Engine, pending: Pending, number: int, pid: int) -> None:
        self._inner = inner
        self._pending = pending
        self.number = number
        self.pid = pid

    def wait(self, *, observe: bool = False) -> Operation[Exit]:
        """Wait until the child ends. With `observe` it can be waited for again.

        While the wait runs, everything else here raises BusyError. Cancel the wait first, for
        example to end the child after some time.
        """
        inner = self._inner
        return Operation(
            inner,
            self._pending,
            lambda tag: native.start(
                inner, "wait_child", tag, file=self.number, flags=int(observe)
            ),
            _ended,
        )

    def kill(self) -> None:
        """End the child at once. It must still be waited for."""
        self.signal("kill")

    def signal(self, signal: Signal) -> None:
        """Send a signal. Windows, illumos and Solaris have only `"kill"`."""
        self._inner.signal(self.number, number_of(SIGNALS, signal))

    def release(self) -> None:
        """Forget the child, which runs on."""
        self._inner.release(self.number)

    def end(self) -> None:
        """End a child that nobody will wait for."""
        self.kill()
        _ = self.wait()


def _ended(completion: native.Completion) -> Exit:
    if completion.child is None:
        message = "no exit"
        raise AssertionError(message)
    code, signal = completion.child
    return Exit(None, signal) if signal else Exit(code, None)


def _block(texts: Iterable[str | Path]) -> bytes:
    """Each text with a zero byte after it."""
    encoded = [os.fsencode(text) for text in texts]
    if any(b"\0" in text for text in encoded):
        raise InvalidInputError
    return b"".join(text + b"\0" for text in encoded)


def spawn(
    inner: native.Engine,
    pending: Pending,
    program: Path | str,
    arguments: Iterable[Path | str],
    options: Spawning,
) -> Operation[Child]:
    environment = options.get("environment", {})
    if any("=" in name[1:] for name in environment):
        raise InvalidInputError
    data = _block(arguments)
    variables = _block(f"{name}={value}" for name, value in environment.items())
    directory = options.get("directory")
    files = (options.get("stdin"), options.get("stdout"), options.get("stderr"))
    numbers = [0 if file is None else file.number for file in files]

    def finish(completion: native.Completion) -> Child:
        if completion.child is None:
            message = "no child"
            raise AssertionError(message)
        return Child(inner, pending, *completion.child)

    return Operation(
        inner,
        pending,
        lambda tag: native.start(
            inner,
            "spawn",
            tag,
            path=os.fsencode(program),
            second=b"" if directory is None else os.fsencode(directory),
            data=data,
            environment=variables,
            files=numbers,
            flags=int(options.get("inherit_environment", False)),
        ),
        finish,
        Child.end,
    )
