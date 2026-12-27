# C# binding

A provisional binding of charon for .NET 10 and later. It is not published, and it may change. It
calls the [C API](../c/README.md) and covers files, paths, sockets, pipes, streams,
processes, timers and cancellation.

Start with the [quickstart](../../docs/quickstart/csharp.md).

```csharp
await using Engine engine = new();
using CharonFile file = engine.Open("notes.txt");
byte[] buffer = new byte[4096];
int length = await file.ReadAsync(buffer, offset: 0);
await engine.SleepAsync(TimeSpan.FromSeconds(1), cancellationToken);
```

- Operations are tasks. A `CancellationToken` cancels its operation, and the task ends once that
  has ended, with an `OperationCanceledException`. Its inner exception tells what the operation did.
- Failures are `CharonException`, with a kind, the system's code, and what the operation did before
  it failed.
- `OpenAsync` and the operations on paths take a string, or `directory.At("name")` for a path that
  starts at an open directory. A canceled `OpenAsync` leaves no file open.
- `await foreach (CharonSocket socket in listener.AcceptStreamAsync(token))` takes connections with one
  operation. `ReceiveStreamAsync` and `ReadStreamAsync` give data the same way. A slow loop stops the
  stream for a while. Leaving the loop ends the operation and closes the sockets that it did not get.
- `socket.SendFilesAsync` and `ReceiveFilesAsync` pass open files to another process over a
  Unix-domain socket. `file.AsSocket()` makes a socket of such a file.
- `engine.SpawnAsync` starts a program with only the environment and files of its `Command`, unlike
  `Process`. `child.WaitAsync` returns its exit code or signal.
- `engine.EncryptAsync`, `HashAsync`, `SignAsync`, `SealAsync`, `CompressAsync`, `ChecksumAsync` and
  their like compute on the workers of the engine. The library wipes its copies of keys and plain
  text, but not those of .NET.
- A file can also be a device: `file.ConfigureSerialAsync` and `DrainSerialAsync` are for serial lines, `TransferSmbusAsync` for the
  I2C adapters of Linux, and `WaitFenceAsync` for the fences of a GPU. `WatchAsync` tells of changes to a
  file or directory.
- `file.FcntlAsync` runs the `fcntl` commands that charon knows. `UnsafeFcntlAsync`, `UnsafeIoctlAsync` and
  `UnsafeUringCommandAsync` take any command and memory, and the caller vouches for what it does.
  Except for known `fcntl` commands they need a library built with `--cfg charon_hazmat`.
- A `Word` is a number that operations wait on: `WaitWordAsync` waits until `WakeWordAsync` wakes
  it. Without io_uring a wait occupies a worker, and only a wake ends it. `CreatePipeServer` creates
  a server end of a named pipe of Windows.
- `engine.Chain(() => (first, second))` runs the operations that the function starts one after
  another. Each starts once the one before it has completed in full, and a failure cancels the later
  ones. `DeadlineAsync` as the second of two bounds the first, only with io_uring.
- `engine.Reserve` reserves address space whose granules get memory or files behind them. The engine
  reads files into them and writes them out without a copy in C#.
- Reads and writes copy: the library never keeps a pointer to managed memory.
  `SendZeroCopyAsync` saves only the copy of the kernel.
- `Dispose` and `DisposeAsync` cancel what runs and wait for that. An engine that is not disposed
  of keeps its threads until the program ends.
- There is no `offload`, because `Task.Run` does the same.

All native calls are in the project `Charon.Interop`, the only one that allows unsafe code. It
copies the shared library from `../c/target/release` next to the assemblies.

```sh
(cd ../c && cargo build --release)
dotnet build tests
dotnet format tests --verify-no-changes
dotnet run --no-build --project tests -f net10.0
dotnet run --no-build --project tests -f net11.0
```
