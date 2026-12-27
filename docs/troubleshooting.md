# Troubleshooting

Error kinds have the same names in every language, in that language's style:
`Busy` in Rust, `CHARON_ERROR_BUSY` in C, `BusyError` in Python.

## Errors

| Error | Usual cause | What to do |
|---|---|---|
| `Unsupported` | This system or engine cannot run the operation, or it needs an [opt-in](quirks.md#opt-ins) | Look the operation up in the [matrix](coverage.md#matrix). Where it says that an opt-in is needed, enable it in the configuration |
| `Busy` when starting an operation | The engine is full | Wait for a running operation, or choose a larger capacity |
| `Busy` when closing a file | An operation still uses the file | Cancel it, or wait for its end |
| `Canceled` | You or a timeout cancelled the operation, or the engine is ending | Check the effect: it may have moved bytes first |
| `LimitReached` | A limit of the system, such as open files or locked memory | Raise the limit, for example with `ulimit -n` |
| `BadDescriptor` | The file is closed, or not open for this | Check the modes it was opened with |

## Opening a file fails on FreeBSD

An open on the engine that creates or empties a file, such as `File::create`
of the Rust quickstart, needs the opt-in `OPEN_MAY_MODIFY_AT_FD_LIMIT` there.
At the descriptor limit, FreeBSD can change the file system although the open
fails.

## The program does not find the library

This concerns C, C++, Go, Swift and Zig, which link to `libcharon_c`.

- `library not found` while linking: pass the directory of the library, as
  the [quickstart](quickstart/README.md) of the language does.
- `Library not loaded` or `cannot open shared object file` at the start: the
  program has no run path. Add `-Wl,-rpath,DIRECTORY`, or set
  `LD_LIBRARY_PATH` (Linux) or `DYLD_LIBRARY_PATH` (macOS).
- On Windows, `charon_c.dll` must be on `PATH`.

## Java warns about native access

Run the program with `--enable-native-access=ALL-UNNAMED`, or name the module
`io.github.h3xc4t.charon`.

## The program does not end

Closing an engine waits for what cannot be interrupted, such as a name lookup
in the system's resolver or a function that you passed to `offload`.

## io_uring is not used

Many containers and some distributions forbid io_uring. The engine then uses
epoll, and everything except the operations that need io_uring works as
before. In Rust, `Engine::active_backends` tells what an engine uses.

## Asking for help

Open an [issue](https://github.com/h3xc4t/charon/issues) as described in
[CONTRIBUTING.md](../CONTRIBUTING.md#reporting-a-bug). Report vulnerabilities
privately, as [SECURITY.md](../SECURITY.md) describes.
