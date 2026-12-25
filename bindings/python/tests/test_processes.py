"""Child processes. Each child is this Python."""

import asyncio
import os
import sys
from pathlib import Path
from typing import Literal

import pytest

import charon
from charon import errors

LIMIT = 20
WINDOWS = sys.platform == "win32"
KILLED = charon.Exit(1, None) if WINDOWS else charon.Exit(None, 9)
REPORT = """
import os, sys
print(sys.argv[1:], os.environ["CHARON_TEST"], os.getcwd(), sys.stdin.read())
sys.exit(7)
"""


def start() -> charon.Engine:
    # Windows reads and writes a pipe only with this quirk.
    quirks: list[Literal["pool_may_wait"]] = ["pool_may_wait"] if WINDOWS else []
    return charon.Engine(quirks=quirks)


def sleeper(engine: charon.Engine, reader: charon.File) -> charon.Operation[charon.Child]:
    code = "import sys; sys.stdin.read()"
    return engine.spawn(sys.executable, ["-c", code], inherit_environment=True, stdin=reader)


def test_a_child_gets_what_it_is_given() -> None:
    directory = Path.cwd().resolve()
    with start() as engine, engine.pipe().result(LIMIT) as to, engine.pipe().result(LIMIT) as back:
        child = engine.spawn(
            sys.executable,
            ["-c", REPORT, "", "two words", "é"],
            environment={"CHARON_TEST": "a=b", "PYTHONIOENCODING": "utf-8"},
            inherit_environment=True,
            directory=directory,
            stdin=to.reader,
            stdout=back.writer,
            stderr=back.writer,
        ).result(LIMIT)
        assert child.pid not in {0, os.getpid()}
        with pytest.raises(errors.BadDescriptorError):
            to.reader.close()
        assert to.writer.write(b"hello").result(LIMIT) == 5
        to.writer.close()
        report = b""
        while part := back.reader.read(4096).result(LIMIT):
            report += part
        expected = f"['', 'two words', 'é'] a=b {directory} hello"
        assert report.decode().rstrip() == expected
        assert child.wait(observe=True).result(LIMIT) == charon.Exit(7, None)
        assert child.wait().result(LIMIT) == charon.Exit(7, None)
        with pytest.raises(errors.BadDescriptorError):
            child.kill()


def test_a_child_can_be_ended_after_some_time() -> None:
    async def main() -> None:
        async with start() as engine:
            pipe = await engine.pipe()
            child = await sleeper(engine, pipe.reader)
            waiting = child.wait()
            with pytest.raises(errors.BusyError):
                child.kill()
            with pytest.raises(TimeoutError):
                async with asyncio.timeout(0.01):
                    _ = await waiting
            child.kill()
            assert await child.wait() == KILLED
            pipe.close()

    asyncio.run(asyncio.wait_for(main(), LIMIT))


def test_a_child_that_nobody_takes_is_ended() -> None:
    async def main() -> None:
        async with start() as engine:
            pipe = await engine.pipe()

            async def spawn() -> charon.Child:
                return await sleeper(engine, pipe.reader)

            spawning = asyncio.ensure_future(spawn())
            await asyncio.sleep(0)
            _ = spawning.cancel()
            with pytest.raises(asyncio.CancelledError):
                _ = await spawning
            # Nobody reads the pipe once the child is gone.
            with pytest.raises(errors.BrokenPipeError):
                await fill(pipe.writer)

    asyncio.run(asyncio.wait_for(main(), LIMIT))


async def fill(writer: charon.File) -> None:
    while True:
        _ = await writer.write(b"x")
        await asyncio.sleep(0.001)


def test_refusals() -> None:
    with start() as engine:
        missing = Path.cwd() / "no such program"
        with pytest.raises(errors.NotFoundError):
            _ = engine.spawn(missing).result(LIMIT)
        for arguments, environment in ((["\0"], {}), ([], {"a=b": ""}), ([], {"a": "\0"})):
            with pytest.raises(errors.InvalidInputError):
                _ = engine.spawn(missing, arguments, environment=environment)
        pipe = engine.pipe().result(LIMIT)
        child = sleeper(engine, pipe.reader).result(LIMIT)
        if not WINDOWS:
            child.signal("terminate")
            assert child.wait().result(LIMIT) == charon.Exit(None, 15)
        else:
            child.release()
