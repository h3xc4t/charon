# Go binding

A provisional binding of charon for Go 1.27 and later. It is not published, and it may change.
It calls the [C API](../c/README.md) through cgo and covers files, paths, sockets, pipes,
streams, processes, timers and cancellation.

Start with the [quickstart](../../docs/quickstart/go.md).

```go
engine, err := charon.New(charon.Config{})
if err != nil {
	return err
}
defer engine.Close()

ctx, cancel := context.WithTimeout(ctx, time.Second)
defer cancel()
file, err := engine.Open("notes.txt", charon.ForReading)
if err != nil {
	return err
}
n, err := file.ReadAt(ctx, buffer, 0)
```

- A call blocks its goroutine, not a thread. Use more goroutines for more operations at once.
- When the context ends, the operation is canceled and the call returns once it has ended. The
  error then matches both the context's error and `charon.Canceled`.
- `errors.Is` finds a kind such as `charon.NotFound`, and the system's error such as
  `fs.ErrNotExist`. `*charon.Error` also tells what the operation did before it failed.
- `for socket, err := range listener.AcceptStream(ctx)` takes connections with one operation, and
  `ReceiveStream` and `ReadStream` give data the same way. Leaving the loop ends the operation. A
  slow loop stops it for a while, so little waits in memory.
- `socket.SendFiles` and `ReceiveFiles` pass open files to another process over a Unix-domain socket.
  `file.Socket` makes a socket of such a file.
- `engine.Spawn` starts a program with only the environment and files of its `Command`, unlike
  `os/exec`. `child.Wait` returns its exit code or signal.
- `engine.Encrypt`, `Hash`, `Sign`, `Seal`, `Compress`, `Checksum` and their like compute on the
  workers of the engine. The library wipes its copies of keys and plain text, but not Go's.
- A file can also be a device: `file.ConfigureSerial` and `DrainSerial` are for serial lines, `TransferSMBus` for the
  I2C adapters of Linux, and `WaitFence` for the fences of a GPU. `Watch` tells of changes to a
  file or directory.
- `file.Fcntl` runs the `fcntl` commands that charon knows. `UnsafeFcntl`, `UnsafeIoctl` and
  `UnsafeUringCommand` take any command and memory, and the caller vouches for what it does.
  Except for known `fcntl` commands they need a library built with `--cfg charon_hazmat`.
- A `Word` is a number that operations wait on: `WaitWord` waits until `WakeWord` wakes it. Without
  io_uring a wait occupies a worker, and only a wake ends it. `PipeServer` creates a server end of a
  named pipe of Windows.
- `engine.Chain(ctx, step, step)` runs the operation of each function once the one before it has
  completed in full. A failure cancels the later ones. `Deadline` as the second of two bounds the
  first, only with io_uring.
- `engine.Reserve` reserves address space whose granules get memory or files behind them. The engine
  reads files into them and writes them out without a copy in Go.
- Reads and writes copy: the library never keeps a pointer to Go memory.
  `SendZeroCopy` saves only the copy of the kernel.
- There is no `offload`, because a `go` statement does the same.

A program outside this repository names the directory of the shared library, which a release file of
the C API has in `lib`:

```sh
CGO_LDFLAGS="-L$LIB -Wl,-rpath,$LIB" go build
```

In a checkout it links to the shared library in `../c/target/release`:

```sh
(cd ../c && cargo build --release)
go vet ./... && golangci-lint run ./...
go test -race ./...
GOEXPERIMENT=cgocheck2 go test ./...
```

- FreeBSD on ARM64: Go asks for the `bfd` linker, which the base system lacks. Set
  `GOFLAGS=-ldflags=-extldflags=-fuse-ld=lld`. There is no race detector.
- Windows: cgo needs LLVM-MinGW as `CC=clang`, and `charon_c.dll` must be on `PATH`.
