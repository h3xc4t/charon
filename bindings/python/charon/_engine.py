"""The engine and its operations."""

from __future__ import annotations

import asyncio
import threading
import weakref
from pathlib import Path
from typing import TYPE_CHECKING, Literal, Self, Unpack, final

import charon._native as native
from charon._compute import Computing
from charon._files import File, attribute_mode, create_pipe, metadata, opened, place
from charon._files import modes as mode_flags
from charon._memory import Memory
from charon._native import Engine as Native
from charon._operation import Operation, Pending, chain, deliver, stop
from charon._processes import spawn
from charon._settings import milliseconds, positive
from charon._signals import wait_signal
from charon._sockets import create, look_up, pack

if TYPE_CHECKING:
    from collections.abc import Buffer, Iterable, Mapping
    from contextlib import AbstractContextManager
    from datetime import timedelta
    from types import TracebackType

    from charon._files import AttributeMode, Metadata, Mode, OpenMode, Pipe, Place
    from charon._native import Word
    from charon._processes import Child, Signal, Spawning
    from charon._settings import Settings
    from charon._signals import ReceivedSignal
    from charon._sockets import (
        Address,
        Family,
        MulticastGroup,
        NameOption,
        Socket,
        SocketKind,
        SocketOption,
        StreamOption,
    )


@final
class Engine(Computing):
    """An engine on a thread of its own. Any thread may use it."""

    def __init__(self, **settings: Unpack[Settings]) -> None:
        inner = Native(
            capacity=positive(settings.get("capacity", 256)),
            workers=positive(settings.get("workers", 4)),
            quirks=list(settings.get("quirks", ())),
            backends=list(settings.get("backends", ())),
            ring_entries=positive(settings.get("ring_entries", 256)),
            elastic_workers=settings.get("elastic_workers", 0),
            elastic_idle_ms=milliseconds(settings.get("elastic_idle")),
            release_grace_ms=milliseconds(settings.get("release_grace")),
            stream_buffers=settings.get("stream_buffers", 0),
            stream_buffer_size=positive(settings.get("stream_buffer_size", 4096)),
        )
        super().__init__(inner, Pending())
        thread = threading.Thread(
            target=deliver, args=(self._inner, self._pending), name="charon-python", daemon=True
        )
        thread.start()
        # Also when the program ends without closing it.
        self._stop = weakref.finalize(self, stop, self._inner, thread)

    def supports(self, operation: str) -> bool:
        """Whether this engine can run an operation of charon, such as "Read"."""
        return self._inner.supports(operation)

    def open(self, path: Path | str, *modes: Mode) -> File:
        """Open a file, by default for reading. The calling thread waits for the system."""
        wanted = modes or ("read",)
        number = self._inner.open(
            Path(path),
            "read" in wanted,
            "write" in wanted,
            "create" in wanted,
            "truncate" in wanted,
            "exclusive" in wanted,
        )
        return File(self._inner, self._pending, number)

    def open_at(self, path: Place, *modes: Mode | OpenMode) -> Operation[File]:
        """Open a file on the engine, by default for reading.

        A canceled operation closes the file if it was open by then.
        """
        directory, name = place(path)
        flags = mode_flags(modes or ("read",))
        return Operation(
            self._inner,
            self._pending,
            lambda tag: native.start(
                self._inner, "open", tag, file=directory, path=name, flags=flags
            ),
            lambda completion: opened(self._inner, self._pending, completion),
            File.close,
        )

    def socket(
        self,
        family: Family,
        kind: SocketKind = "stream",
        *options: SocketOption,
        settings: Mapping[StreamOption | NameOption, int | str] | None = None,
        group: MulticastGroup | None = None,
    ) -> Operation[Socket]:
        """Create a socket. If the operation is canceled, no socket stays open.

        `"reuse address"` and `"share port"` exclude each other, and so do `"ipv6 only"` and
        `"dual stack"`.

        `settings` has the options that `Socket.set_option` and `Socket.set_option_name` describe,
        and more that only a new socket takes. They are set before anything else can use the socket,
        and if one fails there is none. Times are in nanoseconds.

        - `"keep alive idle"`: The nanoseconds before the first probe of an idle connection, rounded
          up to a second. It turns probes on, as do the next two.
        - `"keep alive interval"`: The nanoseconds between probes, rounded up to a second.
        - `"keep alive count"`: The probes without an answer that end a connection, at least 1.
        - `"fast open"`: Send data with the first packet of a connection: 0 or 1.
        - `"segment size"`: The bytes of each datagram that the system cuts a larger send into, from
          1 to 65535. Linux.
        - `"multicast loop"`: Give this machine its own IPv4 multicast datagrams: 0 or 1.
        - `"multicast loop ipv6"`: Give this machine its own IPv6 multicast datagrams: 0 or 1.
        - `"multicast ttl"`: The TTL of IPv4 multicast datagrams, up to 255.
        - `"multicast hops"`: The hop limit of IPv6 multicast datagrams, up to 255.
        - `"multicast interface"`: The interface that sends IPv4 multicast datagrams, as one of its
          addresses: 0x7f000001 is 127.0.0.1.
        - `"multicast interface ipv6"`: The interface that sends IPv6 multicast datagrams, as its
          index.
        - `"defer accept"`: The nanoseconds for which a connection waits for data before it is
          accepted, rounded up to a second. Linux, FreeBSD and DragonFly, of which only Linux uses
          the time.
        - `"free bind"`: Allow binding to an address that this machine does not have: 0 or 1. Some
          Unix systems.
        - `"transparent"`: Take connections for addresses of others: 0 or 1. Some Unix systems, with
          a privilege.
        - `"tcp timestamps"`: Use the timestamps of TCP: 0 or 1. Windows.
        - `"processor"`: The processor that handles the connection: its number, plus its group
          shifted left by 32 bits, plus the NUMA node shifted left by 16 bits. Windows.
        - `"fail on icmp error"`: End a connection attempt at the first ICMP error: 0 or 1. Windows.
        - `"random port"`: Take a random free port: 0 or 1. Windows and Apple systems.
        - `"reuse unicast port"`: Take the local port as late as possible, so that connections can
          share it: 0 or 1. Windows.
        - `"port scalability"`: Take free ports for each local address and not for all of them: 0 or
          1. Windows.
        - `"incoming cpu"`: Prefer this socket, among those that share its port, for packets that
          this processor received. Linux.
        - `"routing table"`: The routing table. FreeBSD.
        - `"bound interface"`: Use only the interface with this index. Apple systems.
        - `"share with user"`: Let other processes of the same user share the port: 0 or 1. Apple
          systems.
        - `"coalesce"`: Give several datagrams of one sender at once: 0 or 1. The segment size of
          the details then divides them. Linux.
        - `"report hop limit"`: Report the TTL or the hop limit of each datagram: 0 or 1.
        - `"report traffic class"`: Report the type of service or the traffic class of each
          datagram: 0 or 1.
        - `"report timestamp"`: Report when the system received each datagram: 0 or 1.
        - `"report destination"`: Report the address and the interface where each datagram arrived:
          0 or 1. Unix systems.
        - `"transmit reports"`: Report when each datagram was sent: 0 or 1. Linux.
        - `"transmit clock"`: Take a time to send with each datagram: 1 for the time of day, 2 for
          the monotonic clock, 3 for the time since the start of the machine or 4 for TAI, plus 16
          if it is the latest time, and 32 to report a missed one as an error of the socket. Linux.
        - `"device"`: The name of the only network interface to use, up to 15 bytes. Linux.

        `group` is a multicast group to join and an interface: 0 for one that the system takes, else
        for IPv4 an address of it as a number, and for IPv6 its index.
        """
        data = pack(settings or {}, group)
        return create(self._inner, self._pending, (family, kind), options, data)

    def pipe(self) -> Operation[Pipe]:
        """Create a pipe. If the operation is canceled, no end stays open."""
        return create_pipe(self._inner, self._pending)

    def spawn(
        self,
        program: Path | str,
        arguments: Iterable[Path | str] = (),
        **options: Unpack[Spawning],
    ) -> Operation[Child]:
        """Start the program at a path, which is not looked up in `PATH`.

        The child gets only what is named here: without more, an empty environment and the null
        device. The engine closes the three files here once the operation has started. Use
        `Engine.pipe` to talk to the child. `stdout` and `stderr` may be one file.

        Closing the engine does not end the child. If the awaiting task is canceled, no child
        stays.
        """
        return spawn(self._inner, self._pending, program, arguments, options)

    def reserve(self, granule: int, count: int, *, files: bool = False) -> Memory:
        """Reserve address space for `count` granules of `granule` bytes. It takes no memory yet.

        `granule` is a power of two and at least a page of the system; on Windows at least 65536 for
        files. With `files` the granules are for `Memory.map`, and only the system reads and writes
        them: `Memory.read` and `write` refuse them. An engine has at most 16 reservations.
        """
        return Memory(self._inner, self._pending, self._inner.reserve(granule, count, int(files)))

    def wait_signal(self, signals: Iterable[Signal | int]) -> Operation[ReceivedSignal]:
        """Wait for one of these signals, and take it.

        `charon.block_signals` must have named them before the engine started. One wait takes one
        signal. A signal that came earlier is still there, but one that came several times counts
        once, except for a real-time signal.

        macOS needs the quirk `signal_wait_may_block`. On Windows `"interrupt"` needs
        `console_interrupt_may_never_come`, and `"hangup"` and `"terminate"` need
        `console_end_notify_only`.
        """
        return wait_signal(self._inner, self._pending, signals)

    def resolve(
        self, host: str, port: int = 0, family: Literal["ipv4", "ipv6"] | None = None
    ) -> Operation[list[Address]]:
        """Find up to 16 addresses of a host, of one family or of both. Each gets the port.

        Except on Windows it needs the quirk `"dns_may_block"`: a lookup that runs cannot be
        canceled.
        """
        return look_up(self._inner, self._pending, host, port, family)

    def _do(
        self, operation: str, path: Place, to: Place = "", flags: int = 0, data: bytes = b""
    ) -> Operation[None]:
        file, first = place(path)
        directory, second = place(to)
        return Operation(
            self._inner,
            self._pending,
            lambda tag: native.start(
                self._inner,
                operation,
                tag,
                file=file,
                path=first,
                directory=directory,
                second=second,
                flags=flags,
                data=data,
            ),
            lambda _: None,
        )

    def metadata(self, path: Place, *, follow: bool = True) -> Operation[Metadata]:
        """Read the metadata of a file, or with `follow=False` of a symbolic link itself."""
        directory, name = place(path)
        return Operation(
            self._inner,
            self._pending,
            lambda tag: native.start(
                self._inner, "stat", tag, file=directory, path=name, flags=int(not follow)
            ),
            metadata,
        )

    def create_directory(self, path: Place) -> Operation[None]:
        """Create a directory."""
        return self._do("create_directory", path)

    def remove_file(self, path: Place) -> Operation[None]:
        """Remove a file, or a symbolic link itself."""
        return self._do("remove_file", path)

    def remove_directory(self, path: Place) -> Operation[None]:
        """Remove an empty directory."""
        return self._do("remove_directory", path)

    def rename(self, old: Place, new: Place) -> Operation[None]:
        """Rename a file or directory. It replaces a file that has the new name."""
        return self._do("rename", old, new)

    def symlink(self, target: Path | str, link: Place) -> Operation[None]:
        """Create a symbolic link that says `target`."""
        return self._do("symlink", link, target)

    def link(self, old: Place, new: Place, *, follow: bool = True) -> Operation[None]:
        """Give a file another name."""
        return self._do("link", old, new, int(not follow))

    def get_attribute(self, path: Path | str, name: str, size: int) -> Operation[bytes]:
        """Read an extended attribute of up to `size` bytes."""
        _, owner = place(path)
        _, key = place(name)
        return Operation(
            self._inner,
            self._pending,
            lambda tag: native.start(
                self._inner, "get_attribute", tag, path=owner, second=key, size=size
            ),
            lambda completion: completion.data or b"",
        )

    def set_attribute(
        self, path: Path | str, name: str, value: Buffer, *, mode: AttributeMode = "set"
    ) -> Operation[None]:
        """Write an extended attribute."""
        data = memoryview(value).tobytes()
        return self._do("set_attribute", path, name, attribute_mode(mode), data)

    def sleep(self, time: timedelta) -> Operation[None]:
        """Finish after `time`."""
        return Operation(
            self._inner,
            self._pending,
            lambda tag: self._inner.sleep(time, tag),
            lambda _: None,
        )

    def pipe_server(self, name: str, *modes: Literal["read", "write", "exclusive"]) -> File:
        r"""Create a server end of the named pipe `name`, such as `\\.\pipe\name`. Windows only.

        It reads, writes or by default both. "exclusive" fails if the pipe exists. Each server end
        serves one client at a time: `File.connect_pipe` waits for one, and `File.disconnect_pipe`
        ends it. Clients of other computers are refused, but every user of this one can read.
        """
        both = "read" not in modes and "write" not in modes
        number = self._inner.pipe_server(
            name, both or "read" in modes, both or "write" in modes, "exclusive" in modes
        )
        return File(self._inner, self._pending, number)

    def chain(self) -> AbstractContextManager[None]:
        """Run the operations that the `with` block starts one after another.

        They start when the block ends, so do not wait for one inside it. Each starts once the one
        before it has completed in full. If one fails, is canceled or moves less than asked, the
        later ones fail with `CanceledError` and have no effect. If the engine refuses one, the
        block raises and nothing starts.

        A chain has up to 64 operations on open files, sockets, devices, memory and words, or on
        paths. What opens, closes or passes a file cannot be in it, nor streams, processes and
        computing.
        """
        return chain(self._inner, self._pending)

    def deadline(self, time: timedelta) -> Operation[None]:
        """Cancel the operation before it in a chain of two, unless that ends within the time.

        This one completes if the time ran out, and fails with `CanceledError` if not. Only io_uring
        can do this, and not for each operation: `sync` is one that it refuses.
        """
        return Operation(
            self._inner,
            self._pending,
            lambda tag: self._inner.deadline(time, tag),
            lambda _: None,
        )

    def wait_word(self, word: Word, expected: int) -> Operation[None]:
        """Wait until `wake_word` wakes the operation, and then look at `word.value` again.

        It fails with `WouldBlockError` if the word is not `expected`, so a change just before is
        not missed. Without io_uring this needs the quirk "pool_may_wait". Then each wait occupies a
        worker, a cancellation cannot end it once it runs, and `close` waits until it is woken.
        """
        return Operation(
            self._inner,
            self._pending,
            lambda tag: self._inner.word_wait(word, expected, tag),
            lambda _: None,
        )

    def wake_word(self, word: Word, most: int = 1) -> Operation[int]:
        """Wake up to `most` waits for the word, the oldest first, and tell how many it woke."""
        return Operation(
            self._inner,
            self._pending,
            lambda tag: self._inner.word_wake(word, most, tag),
            lambda completion: completion.value or 0,
        )

    def close(self) -> None:
        """Cancel what runs, wait for that, and close the files. A second call does nothing.

        In a coroutine use `async with`, which does not block the event loop.
        """
        _ = self._stop()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        self.close()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        await asyncio.to_thread(self.close)
