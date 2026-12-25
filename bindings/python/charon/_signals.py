"""Signals that are sent to this process."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, final

import charon._native as native
from charon._files import number_of
from charon._operation import Operation
from charon._processes import SIGNALS
from charon.errors import InvalidInputError

if TYPE_CHECKING:
    from collections.abc import Iterable

    from charon._operation import Pending
    from charon._processes import Signal

_REAL_TIME = 100
_REAL_TIME_SIGNALS = 64
_NAMES: dict[int, Signal] = {number: name for name, number in SIGNALS.items()}


@final
@dataclass(frozen=True, slots=True)
class SignalOrigin:
    """How a signal was sent."""

    code: int
    """The system's own `si_code`."""
    pid: int
    """The process that sent it, or 0 if `code` names none."""
    user: int
    value: int
    """The value sent with it, as an integer."""
    pointer: int
    """The same value, as a pointer."""


@final
@dataclass(frozen=True, slots=True)
class ReceivedSignal:
    """A signal that came."""

    signal: Signal | int
    """Its name, or the number of a real-time signal, from 0."""
    origin: SignalOrigin | None
    """`None` where the system does not tell it, as on macOS and Windows."""


def _numbers(signals: Iterable[Signal | int]) -> list[int]:
    numbers: list[int] = []
    for signal in signals:
        if not isinstance(signal, int):
            numbers.append(number_of(SIGNALS, signal))
        elif 0 <= signal < _REAL_TIME_SIGNALS:
            numbers.append(_REAL_TIME + signal)
        else:
            raise InvalidInputError
    return numbers


def block_signals(signals: Iterable[Signal | int]) -> None:
    """Keep signals for `Engine.wait_signal`, so that they no longer do what they usually do.

    A number stands for a real-time signal, from 0. `"kill"` is refused.

    On Unix this blocks them on this thread and on those that it starts later. A signal still ends
    the process if any other thread does not block it. So call this in the main thread, before any
    thread or engine starts. With `"interrupt"`, Ctrl-C no longer raises KeyboardInterrupt.

    On Windows only `"interrupt"` (Ctrl-C), `"quit"` (Ctrl-Break), `"hangup"` and `"terminate"`
    exist. The last two are only told: Windows ends the process anyway.
    """
    native.block_signals(_numbers(signals))


def wait_signal(
    inner: native.Engine, pending: Pending, signals: Iterable[Signal | int]
) -> Operation[ReceivedSignal]:
    numbers = bytes(_numbers(signals))
    return Operation(
        inner, pending, lambda tag: native.start(inner, "wait_signal", tag, data=numbers), _received
    )


def _received(completion: native.Completion) -> ReceivedSignal:
    if completion.signal is None:
        message = "no signal"
        raise AssertionError(message)
    number, known, *origin = completion.signal
    signal = _NAMES[number] if number < _REAL_TIME else number - _REAL_TIME
    return ReceivedSignal(signal, SignalOrigin(*origin) if known else None)
