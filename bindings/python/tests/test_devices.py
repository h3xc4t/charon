"""Changes of files, and serial lines."""

from __future__ import annotations

import sys
from typing import TYPE_CHECKING

import pytest

import charon
from charon import errors

if TYPE_CHECKING:
    from pathlib import Path

    from charon._files import SmbusTransfer

LIMIT = 20


def test_a_change_of_a_file_ends_a_watch(tmp_path: Path) -> None:
    with (
        charon.Engine() as engine,
        engine.open(tmp_path / "file", "read", "write", "create") as file,
    ):
        if not engine.supports("WatchVnode"):
            with pytest.raises(errors.UnsupportedError):
                _ = file.watch("write").result(LIMIT)
            return
        watch = file.watch("write", "delete")
        _ = file.write(b"new", offset=0).result(LIMIT)
        assert watch.result(LIMIT) == {"write"}


def test_a_file_is_no_device(tmp_path: Path) -> None:
    with (
        charon.Engine() as engine,
        engine.open(tmp_path / "file", "read", "write", "create") as file,
    ):
        for start in (
            lambda: file.configure_serial(9600),
            lambda: file.discard_serial("received", "unsent"),
            file.set_exclusive,
            file.drain_serial,
            lambda: file.wait_serial("cts"),
            file.wait_fence,
            file.i2c_functions,
            lambda: file.select_i2c(8),
            lambda: file.transfer_smbus("read byte", 1),
        ):
            with pytest.raises(errors.CharonError):
                _ = start().result(LIMIT)
        wrong: list[tuple[SmbusTransfer, int, int]] = [
            ("send byte", 0, 256),
            ("write byte", 256, 1),
            ("read word", 1, 1),
        ]
        for transfer, command, value in wrong:
            with pytest.raises(errors.InvalidInputError):
                _ = file.transfer_smbus(transfer, command, value).result(LIMIT)
        with pytest.raises(errors.InvalidInputError):
            _ = file.configure_serial(9600, data_bits=4).result(LIMIT)


def test_commands_run_by_number(tmp_path: Path) -> None:
    """The module is built without `charon_hazmat`."""
    get_flags = 3
    with (
        charon.Engine() as engine,
        engine.open(tmp_path / "file", "read", "write", "create") as file,
    ):
        if sys.platform == "win32":
            with pytest.raises(errors.UnsupportedError):
                _ = file.fcntl(get_flags).result(LIMIT)
        else:
            flags = file.fcntl(get_flags).result(LIMIT)
            assert flags & 3 == 2
            assert file.unsafe_fcntl(get_flags).result(LIMIT) == (flags, b"")
            with pytest.raises(errors.InvalidInputError):
                _ = file.fcntl(get_flags, 1).result(LIMIT)
        if sys.platform in {"linux", "darwin"}:
            # F_GETLK, and in struct flock the place of l_type with F_RDLCK, which becomes F_UNLCK.
            get_lock, kind, shared = (5, 0, 0) if sys.platform == "linux" else (7, 20, 1)
            lock = bytearray(32)
            lock[kind] = shared
            memory = file.unsafe_fcntl(get_lock, lock).result(LIMIT).memory
            assert len(memory) == len(lock)
            assert memory[kind] == 2
        for command in (2147483648, -2147483649):
            with pytest.raises(errors.InvalidInputError):
                _ = file.fcntl(command).result(LIMIT)
        for argument in (None, -1, b"new"):
            with pytest.raises(errors.UnsupportedError):
                _ = file.unsafe_ioctl(0, argument).result(LIMIT)
        with pytest.raises(errors.UnsupportedError):
            _ = file.unsafe_uring_command(0, bytes(16), b"new").result(LIMIT)
        with pytest.raises(errors.InvalidInputError):
            _ = file.unsafe_uring_command(0, b"short").result(LIMIT)


@pytest.mark.skipif(sys.platform != "linux", reason="other systems refuse the controlling end")
def test_a_terminal_is_configured() -> None:
    with (
        charon.Engine(quirks=["pool_may_wait"]) as engine,
        engine.open("/dev/ptmx", "read", "write") as file,
    ):
        file.configure_serial(19200, stop_bits=2, flow="software").result(LIMIT)
        file.discard_serial("received", "unsent").result(LIMIT)
        file.set_exclusive().result(LIMIT)
        file.set_exclusive(exclusive=False).result(LIMIT)
        file.drain_serial().result(LIMIT)
