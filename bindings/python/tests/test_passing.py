"""Open files that travel over a Unix-domain socket."""

import asyncio
import sys
from pathlib import Path

import pytest

import charon
from charon import errors

LIMIT = 20

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Windows refuses it")


def start() -> charon.Engine:
    return charon.Engine(quirks=["recv_handles_late_cloexec", "unix_path_connect_may_block"])


def pair(engine: charon.Engine) -> tuple[charon.Socket, charon.Socket]:
    # A relative path, because the system limits its length.
    path = Path("passing.socket")
    path.unlink(missing_ok=True)
    listener, client = (engine.socket("unix").result(LIMIT) for _ in range(2))
    listener.bind(charon.UnixAddress(path)).result(LIMIT)
    listener.listen().result(LIMIT)
    client.connect(charon.UnixAddress(path)).result(LIMIT)
    path.unlink()
    server = listener.accept().result(LIMIT)
    listener.close()
    return client, server


def test_files_and_sockets_arrive() -> None:
    with start() as engine:
        client, server = pair(engine)
        pipe = engine.pipe().result(LIMIT)
        client.send_files([pipe.writer, client.file], 200).result(LIMIT)
        pipe.writer.close()
        received = server.receive_files().result(LIMIT)
        assert received is not None
        assert received.marker == 200
        writer, copy = received.files
        assert writer.write(b"hello").result(LIMIT) == 5
        assert pipe.reader.read(9).result(LIMIT) == b"hello"
        with charon.Socket.of(copy) as socket:
            assert socket.file.write(b"x").result(LIMIT) == 1
        assert server.receive(9).result(LIMIT) == b"x"
        writer.close()
        assert pipe.reader.read(9).result(LIMIT) == b""

        client.close()
        assert server.receive_files().result(LIMIT) is None


def test_more_files_than_allowed_are_refused() -> None:
    with start() as engine:
        client, server = pair(engine)
        client.send_files([client.file] * 2).result(LIMIT)
        with pytest.raises(errors.LimitReachedError):
            _ = server.receive_files(1).result(LIMIT)
        for count, marker in ((0, 0), (17, 0), (1, 256)):
            with pytest.raises(errors.InvalidInputError):
                _ = client.send_files([client.file] * count, marker)
        with pytest.raises(errors.InvalidInputError):
            _ = server.receive_files(17)


def test_files_that_nobody_takes_are_closed() -> None:
    async def main() -> None:
        async with start() as engine:
            client, server = pair(engine)
            pipe = await engine.pipe()
            await client.send_files([pipe.writer])
            pipe.writer.close()
            receiving = asyncio.ensure_future(wait(server.receive_files()))
            await asyncio.sleep(0)
            _ = receiving.cancel()
            with pytest.raises(asyncio.CancelledError):
                _ = await receiving
            # Closing the socket drops the message if the receive did not take it.
            while True:
                try:
                    server.close()
                    break
                except errors.BusyError:
                    await asyncio.sleep(0.001)
            assert await pipe.reader.read(1) == b""

    asyncio.run(asyncio.wait_for(main(), LIMIT))


async def wait(
    operation: charon.Operation[charon.ReceivedFiles | None],
) -> charon.ReceivedFiles | None:
    return await operation
