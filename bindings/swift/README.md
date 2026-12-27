# Swift binding

A provisional binding of charon for Swift 6.4 on macOS 15 and later, and on Linux. It is not
published, and it may change. It calls the [C API](../c/README.md) and covers files, paths,
sockets, pipes, streams, processes, timers and cancellation.

Start with the [quickstart](../../docs/quickstart/swift.md).

```swift
let engine = try Engine()
let file = try await engine.open("notes.txt")
let start = try await file.read(4096, at: 0)
try await engine.sleep(for: .seconds(1))
await engine.close()
```

- Cancelling a task cancels its operation. The call returns once that has ended, with the error
  `canceled` or, if it ended first, its result.
- Every call throws `CharonError`, which has the system's code and what the operation did before
  it failed.
- A path is a `String`, or `directory.at("name")` for one that starts at an open directory.
- A canceled `open` closes the file if it was open by then.
- `for try await socket in try listener.acceptStream()` takes connections with one operation.
  `receiveStream` and `readStream` give data the same way. A slow task stops the stream for a while.
  After leaving the loop early, call `end` on the stream before you close its socket.
- `engine.spawn` starts a program with only the environment and files of its `Command`, unlike
  `Process` of Foundation. `child.wait()` returns its exit code or signal.
- `engine.encrypt`, `hash`, `sign`, `seal`, `compress`, `checksum` and their like compute on the
  workers of the engine. The library wipes its copies of keys and plain text, but not Swift's.
- A file can also be a device: `file.configureSerial` and `drainSerial` are for serial lines, `transferSmbus` for the
  I2C adapters of Linux, and `waitFence` for the fences of a GPU. `watch` tells of changes to a
  file or directory.
- `file.fcntl` runs the `fcntl` commands that charon knows. `unsafeFcntl`, `unsafeIoctl` and
  `unsafeUringCommand` take any command and memory, and the caller vouches for what it does.
  Except for known `fcntl` commands they need a library built with `--cfg charon_hazmat`.
- A `Word` is a number that operations wait on: `wait(for:while:)` waits until `wake(_:most:)` wakes
  it. Without io_uring a wait occupies a worker, and only a wake ends it. `pipeServer` creates a
  server end of a named pipe of Windows.
- `engine.chain({ … }, { … })` runs the operation of each closure once the one before it has
  completed in full. A failure cancels the later ones. `deadline(after:)` as the second of two
  bounds the first, only with io_uring.
- `engine.reserve` reserves address space whose granules get memory or files behind them. The engine
  reads files into them and writes them out without a copy in Swift.
- `blockSignals` before any task or engine starts keeps signals for `engine.waitSignal`. On Linux
  this needs a synchronous `main`, as in `Tests/SignalCheck/main.swift`.
- Reads and writes copy: the library never keeps a pointer to Swift memory.
  `sendZeroCopy` saves only the copy of the kernel.
- An open file keeps its engine alive. Dropping the last reference to either one closes it.
- `socket.sendFiles` and `receiveFiles` pass open files to another process over a Unix-domain socket.
  `Socket(file)` makes a socket of such a file.
- There is no `offload`, because tasks and threads do the same.

The engine has a thread of its own, and the library allows calls from any thread, so there is no
actor. All unsafe code is in `Native.swift`, under strict memory safety.

The manifest is at the top of the repository, because SwiftPM reads no other. A package that depends
on it names the directory of the shared library, which a release file of the C API has in `lib`:

```sh
swift build -Xlinker "-L$LIB" -Xlinker -rpath -Xlinker "$LIB"
```

A checkout links to the shared library in `bindings/c/target/release`. Run these at the top of the
repository:

```sh
(cd bindings/c && cargo build --release)
swift-format lint -s -r --configuration bindings/swift/.swift-format bindings/swift Package.swift
swift test
swift run SignalCheck
swift test --sanitize address --scratch-path .build/address
swift test --sanitize thread --scratch-path .build/thread   # macOS only
```

On Linux, the build system of Swift 6.4 may stop with `Could not parse output of` `ld`. Add
`--build-system native` then.

On Linux the thread sanitizer does not know the locks of `Synchronization.Mutex`, and reports a
race for any program that uses one.
