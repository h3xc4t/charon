import asyncio
import gc
import socket
import threading
import time
from contextlib import suppress

import pytest

import charon
from charon import errors

LIMIT = 20


def listen(engine: charon.Engine) -> tuple[charon.Socket, tuple[str, int]]:
    listener = engine.socket("ipv4", "stream", "reuse address").result(LIMIT)
    listener.bind(charon.IPAddress.of("127.0.0.1", 0)).result(LIMIT)
    listener.listen(64).result(LIMIT)
    own = listener.local_address()
    assert isinstance(own, charon.IPAddress)
    return listener, ("127.0.0.1", own.port)


def connect(address: tuple[str, int]) -> socket.socket:
    return socket.create_connection(address, LIMIT)


def test_a_stream_gives_all_items_in_order() -> None:
    with charon.Engine(stream_buffers=8, stream_buffer_size=1024) as engine:
        listener, address = listen(engine)
        # More than wait for the program.
        peers = [connect(address) for _ in range(40)]
        stream = listener.accept_stream()
        accepted = [next(stream) for _ in peers]
        stream.cancel()
        with pytest.raises(errors.CanceledError):
            _ = next(stream)
        assert list(stream) == []

        sent = bytes(range(251)) * 1000

        def send() -> None:
            peers[0].sendall(sent)
            peers[0].close()

        thread = threading.Thread(target=send)
        thread.start()
        received = b""
        with accepted[0].receive_stream() as parts:
            for part in parts:
                received += part
                if len(received) % 5 == 0:
                    time.sleep(0.001)
        thread.join()
        assert received == sent

        # Leaving the block ends the operation, so nothing uses the socket.
        peers[1].sendall(b"x")
        with accepted[1].receive_stream() as parts:
            assert next(parts) == b"x"
        accepted[1].close()
        for peer in peers:
            peer.close()


def test_a_pipe_and_a_missing_setting() -> None:
    with charon.Engine() as engine:
        listener, _ = listen(engine)
        with pytest.raises(errors.InvalidInputError):
            _ = listener.receive_stream()
    with charon.Engine(stream_buffers=2) as engine, engine.pipe().result(LIMIT) as pipe:
        assert pipe.writer.write(b"pipe").result(LIMIT) == 4
        pipe.writer.close()
        assert b"".join(pipe.reader.read_stream()) == b"pipe"


def test_connections_that_nobody_takes_are_closed() -> None:
    with charon.Engine() as engine:
        listener, address = listen(engine)
        with listener.accept_stream():
            waiting = [connect(address) for _ in range(4)]
            time.sleep(0.05)
        dropped = listener.accept_stream()
        waiting += [connect(address) for _ in range(4)]
        time.sleep(0.05)
        del dropped
        _ = gc.collect()
        for peer in waiting:
            with suppress(ConnectionResetError):
                assert peer.recv(1) == b""
            peer.close()


def test_a_task_that_is_canceled_loses_no_item() -> None:
    async def main() -> None:
        async with charon.Engine(stream_buffers=8) as engine:
            listener, address = listen(engine)
            async with listener.accept_stream() as connections:
                with pytest.raises(TimeoutError):
                    async with asyncio.timeout(0.01):
                        _ = await anext(connections)
                with connect(address) as peer:
                    server = await anext(connections)
                    async with server.receive_stream() as parts:
                        peer.sendall(b"hello")
                        assert await anext(parts) == b"hello"
                        peer.shutdown(socket.SHUT_WR)
                        assert [part async for part in parts] == []
                    server.close()
            listener.close()

    asyncio.run(main())
