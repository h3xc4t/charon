import asyncio
import gc
import subprocess
import sys
import threading
import time
from datetime import timedelta
from pathlib import Path

import pytest

import charon
from charon import errors

LONG = timedelta(hours=1)
LIMIT = 20


def test_files(tmp_path: Path) -> None:
    path = tmp_path / "file"
    with charon.Engine() as engine:
        assert engine.supports("Read")
        with pytest.raises(errors.NotFoundError):
            _ = engine.supports("read")
        with engine.open(path, "read", "write", "create", "truncate") as file:
            assert file.write(b"carried across", offset=0).result(LIMIT) == 14
            assert file.write(memoryview(bytearray(b"C")), offset=0).result(LIMIT) == 1
            assert file.read(100, offset=8).result(LIMIT) == b"across"
            assert file.read(100, offset=1000).result(LIMIT) == b""
            assert file.write(b"", offset=0).result(LIMIT) == 0
        with pytest.raises(errors.BadDescriptorError):
            _ = file.read(1, offset=0)
        assert path.read_bytes() == b"Carried across"
        with pytest.raises(errors.NotFoundError) as missing:
            _ = engine.open(tmp_path / "missing")
        assert missing.value.os_code != 0
    engine.close()
    with pytest.raises(errors.ClosedError):
        _ = engine.sleep(LONG)


def test_every_error_kind_has_a_class() -> None:
    source = (Path(__file__).parents[3] / "src" / "error.rs").read_text()
    body = source.split("pub enum ErrorKind {")[1].split("\n}")[0]
    kinds = [line.strip()[:-1] for line in body.splitlines() if line.strip()[:-1].isalnum()]
    assert len(kinds) > 20
    assert [kind for kind in kinds if not hasattr(errors, f"{kind}Error")] == []


def test_settings() -> None:
    engine = charon.Engine(
        quirks=["dns_may_block", "pool_may_wait"],
        backends=["linux_epoll", "darwin_kqueue", "bsd_kqueue", "win_iocp"],
        ring_entries=8,
        elastic_workers=2,
        elastic_idle=timedelta(milliseconds=1),
        release_grace=timedelta(seconds=1),
    )
    # Only the workers and io_uring can open a file.
    with engine, pytest.raises(errors.UnsupportedError):
        _ = engine.open_at(".").result()
    with pytest.raises(errors.InvalidInputError):
        _ = charon.Engine(quirks=["none"])  # type: ignore[list-item]  # pyright: ignore[reportArgumentType]
    with pytest.raises(errors.InvalidInputError):
        _ = charon.Engine(capacity=0)


def test_cancel_and_limits() -> None:
    with charon.Engine(capacity=1) as engine:
        long = engine.sleep(LONG)
        with pytest.raises(errors.BusyError):
            _ = engine.sleep(LONG)
        with pytest.raises(TimeoutError):
            long.result(0.01)
        assert not long.done
        long.cancel()
        with pytest.raises(errors.CanceledError) as canceled:
            long.result(LIMIT)
        assert canceled.value.effect == "none"
        long.cancel()
        with pytest.raises(errors.UnsupportedError):
            _ = engine.offload(lambda: 1)


def test_offload() -> None:
    def fail() -> None:
        raise ValueError("no")

    with charon.Engine(quirks=["offload_may_block"]) as engine:
        assert engine.offload(lambda: {"answer": 42}).result(LIMIT) == {"answer": 42}
        with pytest.raises(ValueError, match="no"):
            engine.offload(fail).result(LIMIT)
        names = engine.offload(lambda: threading.current_thread() is threading.main_thread())
        assert names.result(LIMIT) is False


def test_close_waits_for_a_function_that_needs_the_interpreter() -> None:
    ended: list[bool] = []
    started = threading.Event()

    def slow() -> None:
        started.set()
        time.sleep(0.05)
        ended.append(True)

    engine = charon.Engine(quirks=["offload_may_block"])
    operation = engine.offload(slow)
    assert started.wait(LIMIT)
    engine.close()
    assert ended == [True]
    assert operation.done


def test_closing_cancels_what_runs() -> None:
    engine = charon.Engine()
    operation = engine.sleep(LONG)
    del engine
    _ = gc.collect()
    with pytest.raises(errors.CanceledError):
        operation.result(LIMIT)


def test_threads() -> None:
    def work(engine: charon.Engine, failures: list[BaseException]) -> None:
        try:
            for _ in range(200):
                engine.sleep(timedelta(0)).result(LIMIT)
        except charon.CharonError as error:
            failures.append(error)

    failures: list[BaseException] = []
    with charon.Engine() as engine:
        threads = [threading.Thread(target=work, args=(engine, failures)) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    assert failures == []


def test_asyncio(tmp_path: Path) -> None:
    async def copy() -> bytes:
        async with charon.Engine(quirks=["offload_may_block"]) as engine:
            with engine.open(tmp_path / "file", "read", "write", "create") as file:
                assert await file.write(b"one", offset=0) == 3
                pieces = await asyncio.gather(*(file.read(1, offset=at) for at in range(3)))
                assert await engine.offload(lambda: 7) == 7
                return b"".join(pieces)

    assert asyncio.run(copy()) == b"one"


def test_asyncio_cancellation_stops_the_operation() -> None:
    async def expire() -> None:
        async with charon.Engine() as engine:
            operation = engine.sleep(LONG)
            with pytest.raises(TimeoutError):
                async with asyncio.timeout(0.01):
                    await operation
            with pytest.raises(errors.CanceledError):
                await operation

    asyncio.run(expire())


def test_a_program_can_end_without_closing() -> None:
    program = """
import charon, datetime
engine = charon.Engine()
operation = engine.sleep(datetime.timedelta(hours=1))
"""
    _ = subprocess.run([sys.executable, "-c", program], check=True, timeout=LIMIT)  # noqa: S603
