# Zig binding

A provisional binding of charon for Zig 0.17.1. It is not published, and it may change. It calls
the [C API](../c/README.md) and covers files, paths, sockets, pipes, streams,
processes, timers and cancellation.

Start with the [quickstart](../../docs/quickstart/zig.md).

```zig
var engine: charon.Engine = undefined;
try engine.init(io, .{});
defer engine.deinit(io);

const file = try (try engine.open(io, .of("notes.txt"), .{ .read = true })).get();
const len = try (try file.read(io, &buffer, 0)).get();
try (try engine.sleep(io, .fromSeconds(1))).get();
```

- Each call waits through `std.Io`. Use `io.concurrent` to run several at once.
- A call returns an `Outcome`: the result, or a `Failure` with the system's code and what the
  operation did before it failed. `get` turns that into a plain error.
- Canceling a task cancels its operation, and the call returns once that has ended. It returns
  `error.Canceled` if the operation did nothing. Otherwise it returns what happened, and the next
  cancelation point of the task returns `error.Canceled`.
- `directory.at("name")` is a path that starts at an open directory. A canceled `open` closes the
  file if it was open by then.
- `init` needs `io.concurrent`, and blocks one thread of `io` until `deinit`.
- `socket.acceptStream` starts a `Stream` that takes connections with one operation, and `next` gives
  them. `receiveStream` and `readStream` give data the same way. A slow task stops the stream for a
  while. `deinit` ends the operation and closes the sockets that nobody took.
- `socket.sendFiles` and `receiveFiles` pass open files to another process over a Unix-domain socket.
- `engine.spawn` starts a program with only the environment and files of its `Command`. `child.wait`
  returns its exit code or signal.
- `engine.encrypt`, `hash`, `sign`, `seal`, `compress`, `checksum` and their like compute on the
  workers of the engine, and write the result to a buffer of yours. The library wipes its copies of
  keys and plain text.
- A file can also be a device: `file.configureSerial` and `drainSerial` are for serial lines, `transferSmbus` for the
  I2C adapters of Linux, and `waitFence` for the fences of a GPU. `watch` tells of changes to a
  file or directory.
- `file.fcntl` runs the `fcntl` commands that charon knows. `unsafeFcntl`, `unsafeIoctl` and
  `unsafeUringCommand` take any command and memory, and the caller vouches for what it does.
  Except for known `fcntl` commands they need a library built with `--cfg charon_hazmat`.
- A `Word` is a number that operations wait on: `waitWord` waits until `wakeWord` wakes it. Without
  io_uring a wait occupies a worker, and only a wake ends it. `pipeServer` creates a server end of a
  named pipe of Windows.
- `engine.chain(io, .{ .{ File.write, .{ … } }, … })` runs the operation of each step once the one
  before it has completed in full. A failure cancels the later ones. `deadline` as the second of two
  bounds the first, only with io_uring.
- `engine.reserve` reserves address space whose granules get memory or files behind them. The engine
  reads files into them and writes them out without a copy in the program.
- `charon.blockSignals` at the start of `main` keeps signals for `engine.waitSignal`.
- Only streams allocate, with the allocator that you pass. The library copies what is read and written.
- There is no `offload`, because `io.concurrent` does the same.

It links to the shared library in `../c/target/release`:

```sh
(cd ../c && cargo build --release)
zig fmt --check .
zig build test
zig build test -Doptimize=safe
zig build test -Dsanitize-thread=true
```

On Windows, `charon_c.dll` must be on `PATH`. A program that depends on the package passes the
option `library-path`, the directory of the shared library.

Under load the thread sanitizer can report a race between `Engine.deliver` and the caller of an
operation. It does not see how the library, which it does not check, hands a completion over.
