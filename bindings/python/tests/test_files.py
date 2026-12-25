import asyncio
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

import charon
from charon import errors

LIMIT = 20


def test_paths_start_at_an_open_directory(tmp_path: Path) -> None:
    with charon.Engine() as engine:
        engine.create_directory(tmp_path / "d").result(LIMIT)
        top = engine.open_at(tmp_path).result(LIMIT)

        def create() -> charon.File:
            return engine.open_at(top.at("a"), "write", "create", "exclusive").result(LIMIT)

        file = create()
        with pytest.raises(errors.AlreadyExistsError):
            _ = create()
        with pytest.raises(errors.NotADirectoryError):
            _ = engine.create_directory(file.at("b"))
        with pytest.raises(errors.InvalidInputError):
            _ = engine.open_at(top.at("a"), "rea")  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]
        file.truncate(12).result(LIMIT)
        file.sync(data_only=True).result(LIMIT)
        file.sync().result(LIMIT)
        found = engine.metadata(top.at("a")).result(LIMIT)
        assert (found.kind, found.size) == ("file", 12)
        file.close_async().result(LIMIT)
        with pytest.raises(errors.BadDescriptorError):
            _ = file.close_async()

        engine.rename(top.at("a"), top.at("b")).result(LIMIT)
        engine.link(top.at("b"), top.at("c")).result(LIMIT)
        if sys.platform != "win32":
            engine.symlink("b", top.at("s")).result(LIMIT)
            assert engine.metadata(top.at("s"), follow=False).result(LIMIT).kind == "symlink"
            engine.remove_file(top.at("s")).result(LIMIT)
        for name in ("b", "c"):
            engine.remove_file(top.at(name)).result(LIMIT)
        engine.remove_directory(top.at("d")).result(LIMIT)
        with pytest.raises(errors.NotFoundError):
            _ = engine.metadata(top.at("b")).result(LIMIT)
        assert list(tmp_path.iterdir()) == []


def optional(start: Callable[[], charon.Operation[None]]) -> bool:
    """Whether the system has it. The engine or the system refuses what is missing."""
    try:
        start().result(LIMIT)
    except errors.UnsupportedError:
        return False
    return True


def test_locks_attributes_and_space(tmp_path: Path) -> None:
    path = tmp_path / "file"
    with charon.Engine() as engine:
        one = engine.open_at(path, "read", "write", "create").result(LIMIT)
        two = engine.open_at(path, "read", "write").result(LIMIT)
        one.lock(wait=False).result(LIMIT)
        with pytest.raises(errors.WouldBlockError):
            two.lock(shared=True, wait=False).result(LIMIT)
        one.unlock().result(LIMIT)
        two.lock(shared=True, wait=False).result(LIMIT)

        _ = optional(lambda: one.sync_range("write"))
        _ = optional(lambda: one.advise("random"))
        _ = optional(lambda: one.allocate(0, 4096, "reserve keep size"))
        if optional(lambda: one.set_attribute("user.charon", b"abc")):
            assert engine.get_attribute(path, "user.charon", 16).result(LIMIT) == b"abc"
            with pytest.raises(errors.AlreadyExistsError):
                engine.set_attribute(path, "user.charon", b"", mode="create").result(LIMIT)
            assert one.get_attribute("user.charon", 16).result(LIMIT) == b"abc"


def test_an_abandoned_open_gives_its_place_back(tmp_path: Path) -> None:
    async def main() -> None:
        async with charon.Engine(capacity=4) as engine:
            for _ in range(200):
                task = asyncio.create_task(open_one(engine))
                await asyncio.sleep(0)
                _ = task.cancel()
                results = await asyncio.gather(task, return_exceptions=True)
                if isinstance(results[0], charon.File):
                    results[0].close()
            # Whatever was abandoned is closed once its operation has ended.
            files: list[charon.File] = []
            async with asyncio.timeout(LIMIT):
                while len(files) < 4:
                    try:
                        files.append(await open_one(engine))
                    except errors.BusyError:
                        await asyncio.sleep(0.001)

    async def open_one(engine: charon.Engine) -> charon.File:
        return await engine.open_at(tmp_path)

    asyncio.run(main())


def test_vectored(tmp_path: Path) -> None:
    with charon.Engine() as engine:
        file = engine.open_at(tmp_path / "file", "read", "write", "create").result(LIMIT)
        assert file.write_vectored(b"one", bytearray(b"two"), offset=0).result(LIMIT) == 6
        assert file.read_vectored(4, 9, 1, offset=0).result(LIMIT) == [b"onet", b"wo", b""]
        with pytest.raises(errors.InvalidInputError):
            _ = file.write_vectored(*[b"x"] * 17, offset=0)
        with pytest.raises(errors.InvalidInputError):
            _ = file.read_vectored(offset=0)

        assert file.direct_alignment() is None
        if engine.supports("CopyFileRange"):
            assert file.copy_range(file, 3, source_offset=0, offset=10).result(LIMIT) == 3
        else:
            with pytest.raises(errors.UnsupportedError):
                _ = file.copy_range(file, 3, source_offset=0, offset=10)
        file.close()
        with pytest.raises(errors.BadDescriptorError):
            _ = file.direct_alignment()


def test_sockets() -> None:
    with charon.Engine() as engine:
        listener = engine.socket("ipv6", "stream", "reuse address", "ipv6 only").result(LIMIT)
        listener.bind(charon.IPAddress.of("::1", 0)).result(LIMIT)
        listener.listen(8).result(LIMIT)
        address = listener.local_address()
        assert isinstance(address, charon.IPAddress)
        client = engine.socket("ipv6").result(LIMIT)
        with pytest.raises(errors.NotConnectedError):
            _ = client.peer_address()
        client.connect(address).result(LIMIT)
        with listener.accept().result(LIMIT) as server:
            assert server.peer_address() == client.local_address()
            sent = client.send(b"hello") if engine.supports("Send") else client.file.write(b"hello")
            assert sent.result(LIMIT) == 5
            if engine.supports("PollReady"):
                assert "read" in server.file.poll("read").result(LIMIT)
            assert server.receive(100).result(LIMIT) == b"hello"
            client.shutdown("send").result(LIMIT)
            assert server.receive(100).result(LIMIT) == b""

        waiting = listener.accept()
        waiting.cancel()
        with pytest.raises(errors.CanceledError):
            _ = waiting.result(LIMIT)
        with pytest.raises(errors.InvalidInputError):
            _ = client.connect(charon.UnixAddress("a" * 109))
        with pytest.raises(errors.InvalidInputError):
            _ = client.connect(charon.VsockAddress(-1, 0))
        client.close()
        listener.close()
