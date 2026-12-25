"""Signals to this process. The test runner has threads that do not block them, so a child waits."""

import signal
import subprocess
import sys
from typing import Literal

import pytest

import charon
from charon import errors

PROGRAM = """
import subprocess, sys
import charon
from charon import errors

charon.block_signals(["terminate", "quit"])
with charon.Engine(quirks=["signal_wait_may_block"]) as engine:
    for early in (False, True):
        kill = ["/bin/sh", "-c", "kill -TERM $PPID"]
        if early:
            subprocess.run(kill, check=True)
        waiting = engine.wait_signal(["quit", "terminate"])
        if not early:
            subprocess.run(kill, check=True)
        came = waiting.result(20)
        assert came.signal == "terminate", came
        assert (came.origin is None) == (sys.platform == "darwin"), came
    waiting = engine.wait_signal(["quit"])
    waiting.cancel()
    try:
        waiting.result(20)
    except errors.CanceledError:
        print("done")
"""


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no signals to send")
def test_a_signal_to_the_process() -> None:
    done = subprocess.run(  # noqa: S603  # Its own program.
        [sys.executable, "-c", PROGRAM], capture_output=True, text=True, timeout=60, check=False
    )
    assert (done.returncode, done.stdout) == (0, "done\n"), done.stderr


def test_refusals() -> None:
    wrong_sets: list[list[Literal["kill"] | int]] = [[], ["kill"], [64], [-1]]
    with charon.Engine(quirks=["signal_wait_may_block"]) as engine:
        for wrong in wrong_sets:
            with pytest.raises(errors.InvalidInputError):
                charon.block_signals(wrong)
            with pytest.raises(errors.InvalidInputError):
                _ = engine.wait_signal(wrong)
        if sys.platform != "win32":
            assert signal.SIGTERM not in signal.pthread_sigmask(signal.SIG_BLOCK, [])
        # Nothing blocked it.
        with pytest.raises(errors.InvalidInputError):
            _ = engine.wait_signal(["terminate"]).result(20)
