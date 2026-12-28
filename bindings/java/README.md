# Java binding

A provisional binding of charon for Java 25 and later. It is not published, and it may change. It
calls the [C API](../c/README.md) through the FFM API and covers files, paths, sockets, pipes, streams,
processes, timers and cancellation.

Start with the [quickstart](../../docs/quickstart/java.md).

```java
try (Engine engine = new Engine();
        OpenFile file = engine.open(Path.of("notes.txt"), OpenMode.READ)) {
    byte[] start = file.read(4096, 0).join();
    engine.sleep(Duration.ofSeconds(1)).join();
}
```

- Each call starts an operation at once and returns it as a `CompletableFuture`.
- `cancel` asks the engine to stop it. The future then still tells what happened, so it ends with
  a `CharonException` of kind `CANCELED`, and never as "cancelled".
- Dependent actions run on the thread that delivers completions. One that takes long or waits must
  be added with an `Async` method.
- Failures are `CharonException`, with the system's code and what the operation did before it
  failed.
- `engine.open` waits for the system. `openAt` starts an operation, takes a path that may start at an
  open directory, `directory.at("name")`, and leaves no file open if nobody takes its result.
- `listener.acceptStream()` takes connections with one operation, and `next` gives each as a future,
  or null at the end. `receiveStream` and `readStream` give data the same way. A slow program stops
  the stream for a while. Closing the `ItemStream` ends the operation and closes the sockets that
  nobody took.
- `socket.sendFiles` and `receiveFiles` pass open files to another process over a Unix-domain socket.
- `engine.spawn` starts a program with only the environment and files of its `Command`, unlike
  `ProcessBuilder`. The result of `child.await()` is its exit code or signal.
- `engine.encrypt`, `hash`, `sign`, `seal`, `compress`, `checksum` and their like compute on the
  workers of the engine. The library wipes its copies of keys and plain text, but not Java's.
- A file can also be a device: `file.configureSerial` and `drainSerial` are for serial lines, `transferSmbus` for the
  I2C adapters of Linux, and `waitFence` for the fences of a GPU. `watch` tells of changes to a
  file or directory.
- `file.fcntl` runs the `fcntl` commands that charon knows. `unsafeFcntl`, `unsafeIoctl` and
  `unsafeUringCommand` take any command and memory, and the caller vouches for what it does.
  Except for known `fcntl` commands they need a library built with `--cfg charon_hazmat`.
- A `Word` is a number that operations wait on: `waitWord` waits until `wakeWord` wakes it. Without
  io_uring a wait occupies a worker, and only a wake ends it. `pipeServer` creates a server end of a
  named pipe of Windows.
- `engine.chain(() -> …)` runs the operations that the function starts one after another. Each
  starts once the one before it has completed in full, and a failure cancels the later ones.
  `deadline` as the second of two bounds the first, only with io_uring.
- `engine.reserve` reserves address space whose granules get memory or files behind them. The engine
  reads files into them and writes them out without a copy in Java.
- Reads and writes copy. Virtual threads may call every method.
  `sendZeroCopy` saves only the copy of the kernel.
- There is no `offload`, because an executor does the same.

Run a program with `--enable-native-access=io.github.h3xc4t.charon` (or `ALL-UNNAMED` from the
class path), and with `-Dcharon.library=` and the path of the shared library, unless it is on
`java.library.path`. The jar that `../package.py` builds has the library for Linux, macOS and
Windows.

The FFM API is final since Java 22. Java 21 would need a second implementation with JNI, behind the
same package `internal`.

```sh
python3 check.py JDK_HOME...    # compiles with the first one, and tests on each
```

The program checks the format with google-java-format, and compiles with Error Prone and NullAway. It
fetches their jars by checksum.
