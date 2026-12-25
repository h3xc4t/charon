"""Words, and the refusal of named pipes."""

from __future__ import annotations

import sys

import pytest

import charon
from charon import errors

LIMIT = 20


def test_a_wake_ends_a_wait() -> None:
    word = charon.Word(2**32 - 1)
    assert word.add(3) == 2**32 - 1
    assert word.value == 2
    with charon.Engine(quirks=["pool_may_wait"]) as engine:
        with pytest.raises(errors.WouldBlockError):
            engine.wait_word(word, 7).result(LIMIT)
        assert engine.wake_word(word, 5).result(LIMIT) == 0
        wait = engine.wait_word(word, 2)
        # The wait begins at some time.
        while engine.wake_word(word).result(LIMIT) == 0:
            pass
        wait.result(LIMIT)
        word.value = 9
        assert word.value == 9


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has named pipes")
def test_other_systems_have_no_named_pipes() -> None:
    with charon.Engine() as engine, pytest.raises(errors.UnsupportedError):
        _ = engine.pipe_server(r"\\.\pipe\charon-python")
