# C++ interface

A provisional header over the [C API](../c/README.md), for C++23. It is not published, and it may
change. [`include/charon/charon.hpp`](include/charon/charon.hpp) documents each function, and
[`tests/client.cpp`](tests/client.cpp) uses them.

Start with the [quickstart](../../docs/quickstart/cpp.md).

| Class | Use |
| --- | --- |
| `Engine` | Submit with a tag and take completions with `wait`, from any thread. Failures are `std::expected` |
| `Loop` | `co_await` operations. The thread that calls `run_once` resumes the coroutines |

```cpp
Task copy(const charon::Loop &loop, charon::File from, charon::File to) {
    const auto read = co_await loop.read(from, 0, 4096);
    if (read) {
        const auto written = co_await loop.write(to, 0, read->bytes());
    }
}
```

`Task` is your coroutine type: the header brings only what can be awaited.

- Use a `Loop`, and destroy the coroutines that wait on it, on one thread. Destroying a suspended
  coroutine cancels its operation, whose buffers stay with the engine until it has ended.
- A coroutine that still waits when its `Loop` is destroyed is never resumed.
- `Loop::run` awaits any operation of `Engine`, such as `sync`, `rename` or `connect`. Await an open
  with `Loop::open`, a new socket with `Loop::socket` or `Loop::accept`, and a pipe with `Loop::pipe`,
  and files of another process with `Loop::receive_files`. These close what they opened if the coroutine is gone.
- `Loop::accept_stream`, `receive_stream` and `read_stream` give a `Stream`: one operation with many
  completions, which `co_await stream.next()` takes until one has no `more()`. A slow coroutine stops
  the stream for a while. Destroying the `Stream` ends the operation and closes the sockets that
  nobody took.
- `Loop::spawn` starts a program with only the environment and files of its `Command`. If the
  coroutine is gone, the loop ends the child.
- A file can also be a device: `Engine::configure_serial` and `drain_serial` are for serial lines, `transfer_smbus` for the
  I2C adapters of Linux, and `wait_fence` for the fences of a GPU. `watch` tells of changes to a
  file or directory.
- `Engine::fcntl` runs the `fcntl` commands that charon knows. `unsafe_fcntl`, `unsafe_ioctl` and
  `unsafe_uring_command` take any command and memory, and the caller vouches for what it does.
  Except for known `fcntl` commands they need a library built with `--cfg charon_hazmat`.
- A `Word` is a number that operations wait on: `wait_word` waits until `wake_word` wakes it.
  Without io_uring a wait occupies a worker, and only a wake ends it. `pipe_server` creates a server
  end of a named pipe of Windows.
- `loop.chain(loop.write(…), loop.read(…))` runs operations one after another. Each starts once the
  one before it has completed in full, and a failure cancels the later ones. `Engine::chain` and
  `submit_chain` do it without coroutines. `Engine::deadline` as the second of two bounds the first,
  only with io_uring.
- `Engine::reserve` reserves address space whose granules get memory or files behind them. The engine
  reads files into them and writes them out without a copy in the program.
- `Engine::encrypt`, `hash`, `sign`, `seal`, `compress`, `checksum` and their like compute on the
  bytes that you pass. An enumeration names the algorithms of each.
- `block_signals` at the start of `main` keeps signals for `Engine::wait_signal`.
- `Loop::offload` passes on an exception of the function. `Engine::offload` takes a C function,
  which must not throw.
- `Engine::scoped_offload` runs several functions, waits for all of them, and passes on the first
  exception. They can use what is on the stack of the caller. It blocks, so do not call it on the
  thread of a `Loop`.

In CMake, build `../c` with `cargo build --release`, add this directory, and link
`charon::charon`. `cargo test` in `../c` compiles and runs the test. Check the format with
`clang-format --dry-run -Werror include/charon/charon.hpp tests/*.cpp`, version 23.
