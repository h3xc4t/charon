"""Operations that run one after another."""

from __future__ import annotations

from datetime import timedelta
from typing import TYPE_CHECKING

import pytest

import charon

if TYPE_CHECKING:
    from pathlib import Path

LIMIT = 20


def test_a_chain_runs_in_order(tmp_path: Path) -> None:
    with (
        charon.Engine() as engine,
        engine.open(tmp_path / "file", "read", "write", "create") as file,
    ):
        with engine.chain():
            first = file.write(b"first", offset=0)
            later = file.write(b"later", offset=0)
            synced = file.sync()
            read = file.read(10, offset=0)
            assert not first.done
        assert read.result(LIMIT) == b"later"
        assert (first.result(LIMIT), later.result(LIMIT)) == (5, 5)
        synced.result(LIMIT)


def test_a_failure_ends_the_later_operations(tmp_path: Path) -> None:
    path = tmp_path / "file"
    path.touch()
    with (
        charon.Engine() as engine,
        engine.open(path, "read") as reader,
        engine.open(path, "write") as file,
    ):
        with engine.chain():
            refused = reader.write(b"no", offset=0)
            later = file.write(b"no", offset=0)
        with pytest.raises(charon.CharonError) as failure:
            _ = refused.result(LIMIT)
        assert not isinstance(failure.value, charon.errors.CanceledError)
        with pytest.raises(charon.errors.CanceledError):
            _ = later.result(LIMIT)
        assert path.read_bytes() == b""


def test_a_refused_chain_starts_nothing(tmp_path: Path) -> None:
    path = tmp_path / "file"
    with charon.Engine() as engine, engine.open(path, "read", "write", "create") as file:
        writes: list[charon.Operation[int]] = []

        def refused() -> None:
            with engine.chain():
                writes.append(file.write(b"no", offset=0))
                _ = engine.pipe()

        def broken() -> None:
            with engine.chain():
                writes.append(file.write(b"no", offset=0))
                raise KeyError

        with pytest.raises(charon.errors.UnsupportedError):
            refused()
        with pytest.raises(charon.errors.UnsupportedError):
            _ = writes[0].result(LIMIT)
        with pytest.raises(KeyError):
            broken()
        with pytest.raises(charon.errors.CanceledError):
            _ = writes[1].result(LIMIT)
        assert path.read_bytes() == b""
        assert file.write(b"yes", offset=0).result(LIMIT) == 3


def test_an_operation_of_a_chain_can_be_canceled(tmp_path: Path) -> None:
    with (
        charon.Engine() as engine,
        engine.open(tmp_path / "file", "read", "write", "create") as file,
    ):
        with engine.chain():
            sleep = engine.sleep(timedelta(hours=1))
            write = file.write(b"no", offset=0)
        sleep.cancel()
        for operation in (sleep, write):
            with pytest.raises(charon.errors.CanceledError):
                _ = operation.result(LIMIT)


def test_a_deadline_bounds_one_operation() -> None:
    with charon.Engine() as engine:

        def start() -> tuple[charon.Operation[None], charon.Operation[None]]:
            with engine.chain():
                return engine.sleep(timedelta(hours=1)), engine.deadline(timedelta(milliseconds=5))

        if not engine.supports("LinkTimeout"):
            with pytest.raises(charon.errors.UnsupportedError):
                _ = start()
            return
        sleep, deadline = start()
        deadline.result(LIMIT)
        with pytest.raises(charon.errors.CanceledError):
            sleep.result(LIMIT)
