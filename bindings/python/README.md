# Python binding

A provisional binding of charon for Python 3.12 and later. It is not published, and it may change.
It covers files, paths, sockets, pipes, streams, processes, timers and cancellation, like the
[C API](../c/README.md).

Start with the [quickstart](../../docs/quickstart/python.md).

```python
import asyncio
from datetime import timedelta

import charon


async def main() -> None:
    async with charon.Engine() as engine:
        with engine.open("notes.txt", "read") as file:
            print(await file.read(4096, offset=0))
        await engine.sleep(timedelta(seconds=1))


asyncio.run(main())
```

- Each call starts an operation at once. `await` it, or call `result()` to wait without `asyncio`.
- Cancelling the task that awaits an operation also cancels the operation. The engine keeps the
  buffers until it has ended.
- `with listener.accept_stream() as connections` takes connections with one operation, for `for` or
  `async for`. `receive_stream` and `read_stream` give data the same way. A slow program stops the
  stream for a while, so little waits in memory.
- `socket.send_files` and `receive_files` pass open files to another process over a Unix-domain
  socket. `Socket.of` makes a socket of such a file.
- `engine.spawn` starts a program with only the environment and files that it is given, unlike
  `subprocess`. `child.wait()` gives its exit code or signal. After a timeout, `child.kill()` ends it.
- `charon.block_signals` before any other thread starts keeps signals for `engine.wait_signal`.
- A file can also be a device: `file.configure_serial` and `drain_serial` are for serial lines, `transfer_smbus` for the
  I2C adapters of Linux, and `wait_fence` for the fences of a GPU. `watch` tells of changes to a
  file or directory.
- `file.fcntl` runs the `fcntl` commands that charon knows. `unsafe_fcntl`, `unsafe_ioctl` and
  `unsafe_uring_command` take any command and memory, and the caller vouches for what it does.
  Except for known `fcntl` commands they need a module built with `--cfg charon_hazmat`.
- A `Word` is a number that operations wait on: `wait_word` waits until `wake_word` wakes it.
  Without io_uring a wait occupies a worker, and only a wake ends it. `pipe_server` creates a server
  end of a named pipe of Windows.
- `with engine.chain():` runs the operations that the block starts one after another. Each starts
  once the one before it has completed in full, and a failure cancels the later ones. `deadline` as
  the second of two bounds the first, only with io_uring.
- `engine.reserve` reserves address space whose granules get memory or files behind them. The engine
  reads files into them and writes them out without a copy in Python.
- `engine.encrypt`, `hash`, `sign`, `seal`, `compress`, `checksum` and their like compute on the
  workers of the engine. The library wipes its copies of keys and plain text, but not Python's.
- Failures are classes in `charon.errors`, all derived from `CharonError`. They carry the system's
  code and what the operation did before it failed.
- There is no `offload`, because `asyncio.to_thread` and `ThreadPoolExecutor` do the same.
- Any thread may use an engine, also on free-threaded Python.

The native module links to the engine host of `../c` in Rust. Its only unsafe code
starts the commands for which the caller vouches.

```sh
python3 check.py          # with uv: tests on 3.12, 3.15 and free-threaded 3.15, then the checkers
```
