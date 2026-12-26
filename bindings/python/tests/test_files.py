import asyncio
import contextlib
import ipaddress
import sys
import time
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, cast

import pytest

import charon
from charon import errors
from charon._operation import Pending

if TYPE_CHECKING:
    import charon._native as native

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
        assert file.transfer(file, 3, source_offset=0, offset=10).result(LIMIT) == 3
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


def test_datagram_details() -> None:
    with charon.Engine() as engine:
        linux = sys.platform == "linux"
        home = ipaddress.IPv4Address("127.0.0.1")
        receiver = engine.socket(
            "ipv4",
            "datagram",
            settings={
                "report hop limit": 1,
                "report traffic class": 1,
                "report timestamp": 1,
                "report destination": 1,
            },
        ).result(LIMIT)
        receiver.bind(charon.IPAddress(home, 0)).result(LIMIT)
        sender = engine.socket(
            "ipv4", "datagram", settings={"ttl": 9, "transmit reports": 1} if linux else {"ttl": 9}
        ).result(LIMIT)
        sender.send_message(
            b"hello", receiver.local_address(), charon.SendDetails(source=home)
        ).result(LIMIT)
        message = receiver.receive_from(9).result(LIMIT)
        details = message.details
        assert (message.data, details.hop_limit, details.traffic_class) == (b"hello", 9, 0)
        assert (details.destination, details.segment_size) == (charon.IPAddress(home, 0), 0)
        assert abs(time.time() - (details.timestamp or 0) / 1e9) < 3600
        if linux:
            report = sender.receive_transmit_report().result(LIMIT)
            assert report is not None
            assert report.id == 0
            assert abs(time.time() - report.time / 1e9) < 3600
        else:
            with pytest.raises(errors.UnsupportedError):
                _ = sender.receive_transmit_report()
        with pytest.raises(errors.InvalidInputError):
            _ = sender.send_message(b"", None, charon.SendDetails(interface=1))
        with pytest.raises(errors.InvalidInputError):
            _ = sender.send_message(b"", None, charon.SendDetails(segment_size=65536))


def test_datagrams_names_and_options() -> None:
    with charon.Engine(quirks=["dns_may_block"]) as engine:
        found = engine.resolve("127.0.0.1", 0).result(LIMIT)[0]
        assert found == charon.IPAddress.of("127.0.0.1", 0)
        stream = engine.socket("ipv4").result(LIMIT)
        stream.set_option("ttl", 9).result(LIMIT)
        stream.set_option("receive low", 2).result(LIMIT)
        with pytest.raises(errors.InvalidInputError):
            _ = stream.set_option_name("congestion", "")
        if sys.platform == "linux":
            stream.set_option_name("congestion", "cubic").result(LIMIT)
        else:
            with pytest.raises(errors.UnsupportedError):
                _ = stream.set_option_name("tcp stack", "freebsd")
        numbers = engine.socket("ipv4", settings={"no delay": 1, "keep alive count": 4})
        numbers.result(LIMIT).close()
        if sys.platform == "linux":
            engine.socket("ipv4", settings={"device": "lo"}).result(LIMIT).close()
        else:
            with pytest.raises(errors.UnsupportedError):
                _ = engine.socket("ipv4", settings={"device": "lo"})
        with pytest.raises(errors.InvalidInputError):
            _ = engine.socket("ipv4", settings={"multicast ttl": 256})
        with pytest.raises(errors.InvalidInputError):
            _ = engine.socket("ipv4", settings={"device": ""})
        with pytest.raises(errors.InvalidInputError):
            _ = engine.socket("ipv4", settings={"no delay": -1})
        with pytest.raises(errors.InvalidInputError):
            _ = engine.socket("ipv4", group=(ipaddress.IPv4Address("10.1.2.3"), 0))
        group = (ipaddress.IPv4Address("239.1.2.3"), 0x7F000001)
        engine.socket("ipv4", "datagram", group=group).result(LIMIT).close()
        stream.set_option("linger", None).result(LIMIT)
        with pytest.raises(errors.InvalidInputError):
            stream.set_option("ttl", 256).result(LIMIT)

        socket = engine.socket("ipv4", "datagram").result(LIMIT)
        socket.bind(found).result(LIMIT)
        own = socket.local_address()
        socket.send_to(b"hello", own).result(LIMIT)
        assert socket.receive_from(2).result(LIMIT) == charon.Datagram(b"he", own, truncated=True)
        assert own is not None
        socket.connect(own).result(LIMIT)
        socket.send_to(b"").result(LIMIT)
        assert socket.receive_from(2).result(LIMIT).data == b""


def test_zero_copy_sends() -> None:
    with charon.Engine(quirks=["copy_zero_copy_send"]) as engine:
        socket = engine.socket("ipv4", "datagram").result(LIMIT)
        socket.bind(charon.IPAddress.of("127.0.0.1", 0)).result(LIMIT)
        own = socket.local_address()
        assert own is not None
        if engine.supports("SendMsgZeroCopy"):
            socket.send_to_zero_copy(b"to", own).result(LIMIT)
            assert socket.receive_from(9).result(LIMIT).data == b"to"
            socket.connect(own).result(LIMIT)
            socket.send_to_zero_copy(b"peer").result(LIMIT)
            assert socket.receive_from(9).result(LIMIT).data == b"peer"
        if engine.supports("SendZeroCopy"):
            socket.connect(own).result(LIMIT)
            assert socket.send_zero_copy(b"hello").result(LIMIT) == 5
            assert socket.receive_from(9).result(LIMIT).data == b"hello"


def test_pipes() -> None:
    with charon.Engine(capacity=4, quirks=["pool_may_wait"]) as engine:
        # More often than there are places.
        for _ in range(200):
            making = engine.pipe()
            making.cancel()
            with contextlib.suppress(errors.CanceledError):
                making.result(LIMIT).close()
        with engine.pipe().result(LIMIT) as one, engine.pipe().result(LIMIT) as two:
            with pytest.raises(errors.BusyError):
                _ = engine.pipe()
            assert one.writer.write(b"pipe").result(LIMIT) == 4
            if engine.supports("Splice"):
                assert two.writer.tee(one.reader, 100).result(LIMIT) == 4
                assert two.writer.splice(one.reader, 100).result(LIMIT) == 4
                assert two.reader.read(100).result(LIMIT) == b"pipepipe"
            else:
                with pytest.raises(errors.UnsupportedError):
                    _ = two.writer.tee(one.reader, 100).result(LIMIT)
                assert one.reader.read(100).result(LIMIT) == b"pipe"
            # Closing the pipe passes over this end.
            one.writer.close()


@pytest.mark.parametrize("asynchronous", [False, True])
def test_a_failed_transfer_tells_what_is_lost(tmp_path: Path, *, asynchronous: bool) -> None:
    (tmp_path / "file").touch()
    with (
        charon.Engine(quirks=["pool_may_wait"]) as engine,
        engine.open_at(tmp_path / "file", "read").result(LIMIT) as file,
        engine.pipe().result(LIMIT) as pipe,
    ):

        async def wait() -> int:
            return await file.transfer(pipe.reader, 4, offset=0)

        def block() -> int:
            return file.transfer(pipe.reader, 4, offset=0).result(LIMIT)

        assert pipe.writer.write(b"gone").result(LIMIT) == 4
        with pytest.raises(errors.CharonError) as failed:
            _ = asyncio.run(wait()) if asynchronous else block()
        error = failed.value
        assert error.transferred == 0
        # A system that moves the bytes itself refuses before it takes them.
        if error.effect == "none":
            assert error.lost == 0
            assert pipe.reader.read(9).result(LIMIT) == b"gone"
        else:
            assert (error.effect, error.lost) == ("partial_loss", 4)


def test_a_canceled_operation_closes_what_it_opened() -> None:
    closed: list[int] = []
    engine = cast("native.Engine", cast("object", SimpleNamespace(close=closed.append)))
    ended = SimpleNamespace(
        outcome="canceled", effect="committed", transferred=0, lost=0, error=None, file=7, second=8
    )
    pending = Pending()
    tags: list[int] = []

    def submit(tag: int) -> int:
        tags.append(tag)
        return 1

    operation = charon.Operation(engine, pending, submit, lambda _: None)
    pending.take(tags[0])(cast("native.Completion", cast("object", ended)))
    assert closed == [7, 8]
    with pytest.raises(errors.CanceledError):
        operation.result(LIMIT)
