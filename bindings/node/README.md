# Node binding

A provisional binding of charon for Node 24 and later, with types for TypeScript 5.9 and later. It
is not published, and it may change. It covers files, paths, sockets, pipes, streams, processes,
timers and cancellation, like the [C API](../c/README.md).

Start with the [quickstart](../../docs/quickstart/node.md).

```ts
import { Engine } from "charon-io";

await using engine = new Engine();
await using file = await engine.open("notes.txt");
const start = await file.read(4096, { offset: 0 });
await engine.sleep(1000, { signal: AbortSignal.timeout(100) });
```

- An `AbortSignal` cancels its operation. The promise settles once that has ended.
- Failures are `CharonError`, with the kind as `code`, the system's code, and what the operation
  did before it failed. After an abort, `cause` is the reason of the signal.
- `for await (const socket of listener.acceptStream())` takes connections with one operation.
  `receiveStream` and `readStream` give data the same way. A slow loop stops the stream for a while.
  Leaving the loop ends the operation and closes the sockets that it did not get.
- Reads and writes copy, so a buffer may be used again at once.
  `sendZeroCopy` saves only the copy of the kernel.
- A path is a string, or `directory.at("name")` for one that starts at an open directory. An aborted
  `open` leaves no file open.
- `socket.sendFiles` and `receiveFiles` pass open files to another process over a Unix-domain
  socket. `engine.asSocket` makes a socket of such a file.
- `engine.spawn` starts a program with only the environment and files that it is given, unlike
  `node:child_process`. `child.wait()` gives its exit code or signal.
- `engine.encrypt`, `hash`, `sign`, `seal`, `compress`, `checksum` and their like compute on the
  workers of the engine. The library wipes its copies of keys and plain text, but not JavaScript's.
- A file can also be a device: `file.configureSerial` and `drainSerial` are for serial lines, `transferSmbus` for the
  I2C adapters of Linux, and `waitFence` for the fences of a GPU. `watch` tells of changes to a
  file or directory.
- `file.fcntl` runs the `fcntl` commands that charon knows. `unsafeFcntl`, `unsafeIoctl` and
  `unsafeUringCommand` take any command and memory, and the caller vouches for what it does.
  Except for known `fcntl` commands they need a module built with `--cfg charon_hazmat`.
- A `Word` is a number that operations wait on: `waitWord` waits until `wakeWord` wakes it. Without
  io_uring a wait occupies a worker, and only a wake ends it. `pipeServer` creates a server end of a
  named pipe of Windows.
- `engine.chain(() => [first, second])` runs the operations that the function starts one after
  another. Each starts once the one before it has completed in full, and a failure cancels the later
  ones. `deadline` as the second of two bounds the first, only with io_uring.
- `engine.reserve` reserves address space whose granules get memory or files behind them. The engine
  reads files into them and writes them out without a copy in JavaScript.
- Files are closed on Node's pool. The event loop never waits for the disk.
- A running operation keeps the process alive, an idle engine does not. A worker thread may end
  with operations in flight.
- There is no `offload`, because JavaScript functions cannot run on the engine's workers.

The native module links to the engine host of `../c` in Rust. Its only unsafe code
starts the commands for which the caller vouches.

```sh
npm ci --ignore-scripts
npm run check    # builds the module, then lint, types with TypeScript 5.9, 6.0 and 7.1, and tests
```
