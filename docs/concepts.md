# Concepts

What a program needs to know about charon, in any language. The
[architecture](architecture.md) has the exact contract and its promises P1 to
P10. The [quickstarts](quickstart/README.md) show each idea in code.

## Operations and completions

You describe an operation, such as "read 64 bytes at offset 0", and submit it
to an engine. Later you get a completion with the result. An API that only
tells you when a call would not block leaves the call to you. Charon makes the
call, for files as well as for sockets.

Submitting has two possible answers:

- **Rejected.** Nothing started and nothing will come. In Rust you get the
  operation back with its buffer.
- **Accepted.** Exactly one completion comes, also after a cancellation or
  when the engine ends. Only streams, such as "accept every connection", have
  more than one.

## The engine

An engine runs operations and has a fixed capacity, chosen when it starts. A
full engine refuses with `Busy` instead of queueing without bound. Take a
completion or wait for a running operation, then try again.

In Rust an engine belongs to one thread. You drive it yourself, or
`EngineThread` runs it on a thread of its own and gives you futures. In the
other languages the library always has such a thread, and any thread may use
the engine. Close the engine when you are done: that cancels what still runs
and waits for its end.

## Backends

The engine sends each operation to the best mechanism that the system has:
io_uring or epoll on Linux, kqueue on macOS and the BSDs, I/O completion ports
on Windows, event ports on illumos. What none of these can do runs on a small
pool of threads. A backend that is missing is skipped without an error, so the
same program runs in a container that forbids io_uring.
[Coverage](coverage.md) shows where each operation runs.

## Buffers

The engine owns a buffer while an operation uses it, because the kernel may
write to it at any time. In Rust the type system enforces that: submitting
moves the buffer, and the completion returns it. The other languages copy
instead, so your buffer is free again as soon as the call returns.

## Cancellation

Cancelling asks the operation to stop. It may have finished first, so there is
still a completion, and it says what happened. The languages connect this to
what they already have:

| Language | Cancels an operation |
|---|---|
| Rust | Drop the future, or `Engine::cancel` |
| C, C++ | `charon_cancel`; in C++ also destroying the coroutine |
| Python, Swift, Kotlin | Cancel the task or coroutine that waits |
| Node | An `AbortSignal` |
| Go | The end of the `context.Context` |
| C# | A `CancellationToken` |
| Java, Ruby | `cancel` on the operation |
| Zig | `cancel` on the `std.Io` future |

## Failures and effects

A failure has a kind that is alike on every system, such as `NotFound`, and
the system's own code. It also says what the operation did before it failed:

| Effect | Meaning |
|---|---|
| None | It changed nothing. Trying again is safe |
| Partial | Some bytes moved first |
| Partial loss | Some bytes moved first, and others are gone |
| Committed | It took full effect although it was cancelled |
| Uncertain | What it did is unknown |

A read or write that succeeds may move fewer bytes than you asked for. Check
the count, and go on from there.

## Opt-ins

Kernels differ, and some behaviour would break a promise of charon. Such an
operation is refused by default, with `Unsupported`. If the behaviour is fine
for your program, allow it by name in the engine's configuration. For example,
`DNS_MAY_BLOCK` allows name lookups through the system's resolver, which can
occupy a worker for a long time. [Quirks](quirks.md#opt-ins) lists each opt-in
and what you give up.
