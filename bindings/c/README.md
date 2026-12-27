# C API

A provisional C interface to charon. It is not published, and it may change. It covers files,
paths, sockets, pipes, streams, child processes, signals, serial lines, I2C, reserved memory, cryptography,
compression, checksums, timers, offloaded functions, cancellation and capability queries.
[`inventory.txt`](inventory.txt) lists each operation of charon with its C function, or `-`.

Start with the [quickstart](../../docs/quickstart/c.md).

```sh
cargo build --release   # target/release: a shared and a static library
clang-format --dry-run -Werror tests/client.c    # version 23
cargo test              # Rust tests, header check, and a C client in C11, C17 and C23
cargo test --features rayon    # the same, with rayon as a place for functions
```

[`include/charon.h`](include/charon.h) documents each function, and
[`tests/client.c`](tests/client.c) uses all of them.

## Contract

| Subject | Rule |
| --- | --- |
| Threads | The library runs each engine on a thread of its own. Any thread may call any function, except that nothing else may use an engine during `charon_engine_free` |
| Errors | Each function returns a `charon_error` by value. There is no per-thread state, so runtimes that move tasks between threads can use it |
| Submission | The call waits for the engine to accept or refuse. An error means that nothing started and no completion comes |
| Completion | Each accepted operation has exactly one, also after a cancellation or shutdown. Only streams have more. `charon_wait` takes it |
| Streams | `charon_accept_stream`, `charon_receive_stream` and `charon_read_stream` have several completions with one number and tag. All but the last have `more`. A stream waits once it has used up its credit, until `charon_stream_credit` adds to that |
| Tags | A completion carries the tag that the caller gave the operation. A waiting thread can take it before the submitting call returns the operation's number, so find your own state by the tag |
| Capacity | An operation keeps its place until its last completion is taken. A full engine refuses with `CHARON_ERROR_BUSY`: take a completion before you retry |
| Memory | `charon_write` copies its input, and so do the zero-copy sends, which save only the copy of the kernel. A completion owns the bytes of a read until `charon_completion_free` |
| Numbers | Files and operations are numbers, not pointers. A file number stays invalid after its close. An operation number can return after 65,536 further uses of its slot |
| Close | `charon_engine_shutdown` cancels what runs. `charon_engine_free` also waits for its end, so an offloaded function that never returns blocks it |
| Passing files | `charon_send_files` sends copies of open files over a Unix-domain socket, and `charon_receive_files` opens them in the receiver. `charon_completion_file` gives their numbers, and the receiver closes each. Windows refuses both ([sockets](../../docs/sockets.md)) |
| Child processes | `charon_spawn` starts a program with only what its `charon_command` names. `charon_wait_child` gives the exit code or signal, and holds the child until it ends or is canceled. `charon_child_signal` and `charon_child_release` act at once |
| Reserved memory | `charon_reserve` reserves address space in granules that the engine keeps. `charon_commit` puts memory behind them and `charon_map` a file. `charon_read_to_memory` and `charon_write_from_memory` move files without a copy in the program, and no pointer to a granule leaves the engine |
| Devices | An open file can be a serial line, for `charon_serial_configure` and its like, an I2C adapter of Linux, for `charon_i2c_transfer`, or a `sync_file`, for `charon_fence_wait`. `charon_watch` waits for a change of a file or directory. What a system lacks is `CHARON_ERROR_UNSUPPORTED` |
| Words | A `charon_word` is a number of 32 bits that belongs to no engine. `charon_word_wait` waits until `charon_word_wake` wakes it, and fails with `CHARON_ERROR_WOULD_BLOCK` if the word is not the expected number. Without io_uring it needs `CHARON_QUIRK_POOL_MAY_WAIT`, occupies a worker, and only a wake ends it: `charon_engine_free` waits for that |
| Chains | `charon_chain_new` makes a chain. Pass it instead of the engine to the functions that start operations, then start all of them with `charon_chain_submit`. Each starts once the one before it has completed in full, and a failure cancels the later ones. Either all are accepted or none. `charon_deadline` as the second of two bounds the first, only with io_uring. `charon_cancel_tag` cancels an operation whose number is not known yet. |
| Options of a new socket | `charon_socket_with_options` takes any number of them, each once, and sets them before anything else can use the socket. If one fails there is no socket. Some options are only for a new socket |
| Details of datagrams | `charon_completion_datagram` gives the record `charon_datagram` of a received datagram: its time, hop limit, traffic class and destination, and the size of the segments if the system joined several. The options `CHARON_OPTION_REPORT_*` and `CHARON_OPTION_COALESCE` turn them on, and the bits of `known` tell which are there. `charon_send_message` sends with a source, an interface, a size of segments or a time. `charon_receive_transmit_report` tells when a datagram was sent, if `CHARON_OPTION_TRANSMIT_REPORTS` is on. |
| Socket options | `charon_set_option` takes a number and `charon_set_option_name` a name. Each option has its constant on every system, and one that the system does not have is `CHARON_ERROR_UNSUPPORTED`. Times are in nanoseconds, except in `CHARON_OPTION_KEEP_ALIVE_TIMES` |
| Commands by number | `charon_fcntl` runs the `fcntl` commands that charon knows and whose argument is a number. The functions named `charon_unsafe_*` take any command and memory, and the caller vouches for what a command does. Such a command gets a copy of the memory, which the completion gives back as `data`, and its result is `transferred`. `charon_unsafe_ioctl`, `charon_unsafe_uring_command` and unknown `fcntl` commands need a library built with `--cfg charon_hazmat` ([options](../../docs/options.md)) |
| Named pipes | `charon_pipe_server` creates a server end of a Windows pipe for clients of the same computer. `charon_pipe_connect` waits for a client and `charon_pipe_disconnect` ends it. Other systems have `CHARON_ERROR_UNSUPPORTED` |
| Computing | `charon_encrypt`, `charon_hash`, `charon_sign`, `charon_compress`, `charon_checksum` and their like run on the workers of the engine. Each copies its `charon_input` before it returns. The library wipes its copies of keys, input and results of cryptography, but not those of the caller |
| Signals | `charon_block_signals` at the start of `main` keeps signals for `charon_wait_signal`, and `charon_completion_signal` tells which came and who sent it. Every thread must block them, so C#, Go, Java, Kotlin, Node and Ruby have no signal waits |
| Offload | `charon_offload` and `charon_scoped_offload` name the places where a function may run. `CHARON_OFFLOAD_LOCAL` needs `CHARON_QUIRK_OFFLOAD_MAY_BLOCK` ([quirks](../../docs/quirks.md)), and `CHARON_OFFLOAD_RAYON` a library built with `--features rayon`. `charon_scoped_offload` waits until all its functions have returned, so they can use the stack of the caller |
| Direct I/O | A file opened with `CHARON_OPEN_DIRECT` gets direct reads and writes from the same functions. The library aligns the memory; `charon_direct_alignment()` tells what offsets and lengths must be |
| Settings | `charon_config` takes `CHARON_QUIRK_*`, which allow what the engine refuses by default ([quirks](../../docs/quirks.md)), and `CHARON_BACKEND_*`, which limit what it uses. Their numbers are those of the Rust API |
| Versions | Compare `charon_abi_version()` with `CHARON_ABI_VERSION`. `charon_config` states its size. The library refuses settings that it does not know |

Load one copy of the library per process: charon's process-wide state belongs to that copy.

## Changing it

The header is generated. After a change to `src/ffi.rs`, run

```sh
cbindgen --config cbindgen.toml --output include/charon.h
for copy in ../go/internal/ffi ../swift/Sources/CCharon ../zig/src; do cp include/charon.h "$copy"; done
```

with cbindgen 0.29.4 (`cargo install --locked cbindgen`). It is a tool and not a dependency,
because `deny.toml` does not allow its licence, MPL-2.0. cbindgen does not expand macros, so
exported functions stay outside them. A new operation in charon fails `tests/inventory.rs`
until `inventory.txt` lists it, and a new error kind until the table in `src/ffi.rs` has it.

`CC`, `CXX` and `CFLAGS` choose the compilers and extra flags of the client. The files
`tests/*.flags` hold the warnings of the [C guide](../../docs/coding_guidelines/c.md).

`charon_c::host` is the safe Rust layer under the C functions. Bindings that link to Rust
themselves use it directly.
