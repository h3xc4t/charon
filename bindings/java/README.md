# Java binding

A provisional binding of charon for Java 25 and later. It is not published, and it may change. It
calls the [C API](../c/README.md) through the FFM API and covers files, paths, sockets, pipes,
timers and cancellation.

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
- Reads and writes copy. Virtual threads may call every method.
- There is no `offload`, because an executor does the same.

Run a program with `--enable-native-access=io.github.h3xc4t.charon` (or `ALL-UNNAMED` from the
class path), and with `-Dcharon.library=` and the path of the shared library, unless it is on
`java.library.path`.

The FFM API is final since Java 22. Java 21 would need a second implementation with JNI, behind the
same package `internal`.

```sh
python3 check.py JDK_HOME...    # compiles with the first one, and tests on each
```

The program compiles with Error Prone and NullAway, whose jars it fetches by checksum.
