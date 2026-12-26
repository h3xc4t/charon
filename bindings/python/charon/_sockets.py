"""Sockets and their addresses."""

from __future__ import annotations

import ipaddress
import os
import struct
from dataclasses import dataclass
from enum import IntEnum
from pathlib import Path
from typing import TYPE_CHECKING, Literal, Self, final

import charon._native as native
from charon._files import File, flags_of, number_of
from charon._operation import Operation
from charon._stream import WINDOW, Stream
from charon.errors import InvalidInputError, UnsupportedError

if TYPE_CHECKING:
    from collections.abc import Buffer, Callable, Iterable, Mapping
    from types import TracebackType

    from charon._operation import Pending

type Family = Literal["ipv4", "ipv6", "unix", "unix abstract", "vsock"]
type SocketKind = Literal["stream", "datagram", "sequenced"]
type SocketOption = Literal[
    "no delay",
    "keep alive",
    "broadcast",
    "reuse address",
    "share port",
    "ipv6 only",
    "dual stack",
]
type Direction = Literal["receive", "send", "both"]
type StreamOption = Literal[
    "no delay",
    "keep alive",
    "linger",
    "receive buffer",
    "send buffer",
    "ttl",
    "hop limit",
    "type of service",
    "traffic class",
    "not sent low",
    "receive low",
    "max segment",
    "ack frequency",
    "keep alive times",
    "busy poll",
    "prefer busy poll",
    "busy poll budget",
    "max pacing rate",
    "mark",
    "priority",
    "quick ack",
    "user timeout",
    "thin linear timeouts",
    "cork",
    "no push",
    "connect timeout",
    "service type",
    "user cookie",
    "vsock buffer",
    "vsock buffer min",
    "vsock buffer max",
    "vsock connect timeout",
    "keep alive idle",
    "keep alive interval",
    "keep alive count",
    "fast open",
    "segment size",
    "multicast loop",
    "multicast loop ipv6",
    "multicast ttl",
    "multicast hops",
    "multicast interface",
    "multicast interface ipv6",
    "defer accept",
    "free bind",
    "transparent",
    "tcp timestamps",
    "processor",
    "fail on icmp error",
    "random port",
    "reuse unicast port",
    "port scalability",
    "incoming cpu",
    "routing table",
    "bound interface",
    "share with user",
    "coalesce",
    "report hop limit",
    "report traffic class",
    "report timestamp",
    "report destination",
    "transmit reports",
    "transmit clock",
]
type MulticastGroup = tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, int]
type NameOption = Literal["congestion", "tcp stack", "device"]

_FAMILIES = {"ipv4": 1, "ipv6": 2, "unix": 3, "unix abstract": 4, "vsock": 5}
_KINDS = {"stream": 1, "datagram": 2, "sequenced": 3}
_OPTIONS = {
    "no delay": 1,
    "keep alive": 2,
    "broadcast": 4,
    "reuse address": 8,
    "share port": 16,
    "ipv6 only": 32,
    "dual stack": 64,
}
_DIRECTIONS = {"receive": 1, "send": 2, "both": 3}
_STREAM_OPTIONS = {
    "no delay": 1,
    "keep alive": 2,
    "linger": 3,
    "receive buffer": 4,
    "send buffer": 5,
    "ttl": 6,
    "hop limit": 7,
    "type of service": 8,
    "traffic class": 9,
    "not sent low": 10,
    "receive low": 11,
    "max segment": 12,
    "ack frequency": 13,
    "keep alive times": 14,
    "busy poll": 15,
    "prefer busy poll": 16,
    "busy poll budget": 17,
    "max pacing rate": 18,
    "mark": 19,
    "priority": 20,
    "quick ack": 21,
    "user timeout": 22,
    "thin linear timeouts": 23,
    "cork": 24,
    "no push": 25,
    "connect timeout": 26,
    "service type": 27,
    "user cookie": 28,
    "vsock buffer": 29,
    "vsock buffer min": 30,
    "vsock buffer max": 31,
    "vsock connect timeout": 32,
    "keep alive idle": 33,
    "keep alive interval": 34,
    "keep alive count": 35,
    "fast open": 36,
    "segment size": 37,
    "multicast loop": 38,
    "multicast loop ipv6": 39,
    "multicast ttl": 40,
    "multicast hops": 41,
    "multicast interface": 42,
    "multicast interface ipv6": 43,
    "defer accept": 44,
    "free bind": 45,
    "transparent": 46,
    "tcp timestamps": 47,
    "processor": 48,
    "fail on icmp error": 49,
    "random port": 50,
    "reuse unicast port": 51,
    "port scalability": 52,
    "incoming cpu": 53,
    "routing table": 54,
    "bound interface": 55,
    "share with user": 56,
    "coalesce": 57,
    "report hop limit": 58,
    "report traffic class": 59,
    "report timestamp": 60,
    "report destination": 61,
    "transmit reports": 62,
    "transmit clock": 63,
}
_NAME_OPTIONS = {"congestion": 1, "tcp stack": 2, "device": 3}
_MULTICAST_GROUP = 4
_U32 = 0xFFFF_FFFF


class ServiceType(IntEnum):
    """The values of the option `"service type"`."""

    BEST_EFFORT = 0
    """Ordinary traffic, the default."""
    BACKGROUND = 1
    """Transfers that nobody waits for."""
    SIGNALING = 2
    """Call signalling."""
    INTERACTIVE_VIDEO = 3
    """Video of a call."""
    INTERACTIVE_VOICE = 4
    """Voice of a call."""
    RESPONSIVE_MEDIA = 5
    """Audio and video that reacts to the user."""
    STREAMING_MEDIA = 6
    """Audio and video that is streamed ahead."""
    MANAGEMENT = 7
    """Operation and management of networks."""
    RESPONSIVE_DATA = 8
    """Data that a user waits for."""


_LINGER_OFF = 0xFFFF_FFFF_FFFF_FFFF


@final
@dataclass(frozen=True, slots=True)
class IPAddress:
    """An IPv4 or IPv6 address and port. A scope must be the number of the interface."""

    ip: ipaddress.IPv4Address | ipaddress.IPv6Address
    port: int

    @classmethod
    def of(cls, ip: str, port: int) -> Self:
        """Take the address from its text."""
        return cls(ipaddress.ip_address(ip), port)


@final
@dataclass(frozen=True, slots=True)
class UnixAddress:
    """The path of a Unix-domain socket."""

    path: Path | str


@final
@dataclass(frozen=True, slots=True)
class UnixAbstractAddress:
    """A name without a file, on Linux, and without the zero byte before it."""

    name: bytes


@final
@dataclass(frozen=True, slots=True)
class VsockAddress:
    """A virtual machine, on Linux and macOS, by its context identifier."""

    cid: int
    port: int


type Address = IPAddress | UnixAddress | UnixAbstractAddress | VsockAddress


def _raw_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address, port: int
) -> tuple[int, int, int, bytes]:
    if isinstance(ip, ipaddress.IPv4Address):
        return 1, port, 0, ip.packed
    scope = ip.scope_id or "0"
    if not scope.isdecimal():
        raise InvalidInputError
    return 2, port, int(scope), ip.packed


def _numbers(address: Address) -> tuple[int, int, int, bytes]:
    match address:
        case IPAddress(ip, port):
            return _raw_ip(ip, port)
        case UnixAddress(path):
            return (3, 0, 0, os.fsencode(path))
        case UnixAbstractAddress(name):
            return (4, 0, 0, name)
        case VsockAddress(cid, port):
            return (5, port, cid, b"")


def _raw(address: Address) -> tuple[int, int, int, bytes]:
    raw = _numbers(address)
    if not (0 <= raw[1] <= _U32 and 0 <= raw[2] <= _U32):
        raise InvalidInputError
    return raw


def _address(raw: tuple[int, int, int, bytes]) -> Address | None:
    family, port, number, data = raw
    match family:
        case 0:
            return None
        case 1:
            return IPAddress(ipaddress.IPv4Address(data), port)
        case 2:
            ip = ipaddress.IPv6Address(data)
            return IPAddress(ipaddress.IPv6Address(f"{ip}%{number}") if number else ip, port)
        case 3:
            return UnixAddress(Path(os.fsdecode(data)))
        case 4:
            return UnixAbstractAddress(data)
        case 5:
            return VsockAddress(number, port)
        case _:
            raise UnsupportedError


type TransmitStage = Literal["scheduled", "sent", "acknowledged"]

_STAGES: dict[int, TransmitStage] = {1: "scheduled", 2: "sent", 3: "acknowledged"}


@final
@dataclass(frozen=True, slots=True)
class SendDetails:
    """How to send a datagram. A system without one of them refuses it."""

    source: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    """The address of this machine to send from.

    On FreeBSD the socket must be bound to a port of the unspecified address.
    """
    interface: int = 0
    """The index of the interface to use, or 0. For IPv4 not on FreeBSD."""
    segment_size: int = 0
    """Not 0 if the system cuts the data into datagrams of this size. Linux."""
    transmit_time: int = 0
    """When to send it, in nanoseconds of the clock of the setting `"transmit clock"`. Linux."""
    zero_copy: bool = False
    """Send without the copy of the kernel, as for `send_zero_copy`."""


@final
@dataclass(frozen=True, slots=True)
class TransmitReport:
    """When a datagram was sent."""

    id: int
    """Counts the sends of the socket from 0 on."""
    stage: TransmitStage
    """It entered the packet scheduler, the driver of the device got it, or for TCP the peer did."""
    time: int
    """Nanoseconds since 1970."""


@final
@dataclass(frozen=True, slots=True)
class DatagramDetails:
    """What a socket reports of a datagram, if its settings turned it on."""

    timestamp: int | None = None
    """When the system received it, in nanoseconds since 1970."""
    hop_limit: int | None = None
    """The TTL of IPv4 or the hop limit of IPv6."""
    traffic_class: int | None = None
    """The type of service of IPv4 or the traffic class of IPv6."""
    destination: Address | None = None
    """The address to which it was sent, with port 0."""
    interface: int = 0
    """The index of the interface where it arrived, or 0."""
    segment_size: int = 0
    """Not 0 if the data is several datagrams, each of this size but the last, maybe shorter."""
    incomplete: bool = False
    """The system had more details than there was room for."""
    undivided: bool = False
    """It is lost where one datagram ends and the next one begins."""


@final
@dataclass(frozen=True, slots=True)
class Datagram:
    """A datagram that was received."""

    data: bytes
    sender: Address | None
    """Who sent it, if the system told."""
    truncated: bool
    """The datagram was longer. The rest is gone."""
    details: DatagramDetails = DatagramDetails()


@final
@dataclass(frozen=True, slots=True)
class ReceivedFiles:
    """Open files that came over a Unix-domain socket. Close them."""

    marker: int
    """The byte that came with them."""
    files: list[File]
    """The files. Use `Socket.of` for a socket."""

    def close(self) -> None:
        """Close all of them."""
        for file in self.files:
            file.close()


def _datagram(completion: native.Completion) -> Datagram:
    sender = _address(completion.addresses[0]) if completion.addresses else None
    data = completion.data or b""
    if completion.datagram is None:
        return Datagram(data, sender, bool(completion.value))
    (time, known, hops, traffic, segment, interface, _, _), raw = completion.datagram
    details = DatagramDetails(
        timestamp=time if known & 1 else None,
        hop_limit=hops if known & 2 else None,
        traffic_class=traffic if known & 4 else None,
        destination=None if raw is None else _address(raw),
        interface=interface,
        segment_size=segment,
        incomplete=bool(known & 32),
        undivided=bool(known & 64),
    )
    return Datagram(data, sender, bool(completion.value), details)


def _report(completion: native.Completion) -> TransmitReport | None:
    if completion.datagram is None:
        return None
    (time, *_, number, stage), _ = completion.datagram
    return TransmitReport(number, _STAGES[stage], time) if stage in _STAGES else None


def look_up(
    inner: native.Engine, pending: Pending, host: str, port: int, family: Family | None
) -> Operation[list[Address]]:
    if not 0 <= port <= _U32:
        raise InvalidInputError
    flags = 0 if family is None else number_of(_FAMILIES, family)
    return Operation(
        inner,
        pending,
        lambda tag: native.start(
            inner, "resolve", tag, path=host.encode(), offset=port, flags=flags
        ),
        lambda completion: [
            address for raw in completion.addresses if (address := _address(raw)) is not None
        ],
    )


def create(
    inner: native.Engine,
    pending: Pending,
    kind: tuple[Family, SocketKind],
    options: tuple[SocketOption, ...],
    data: bytes,
) -> Operation[Socket]:
    domain, number = number_of(_FAMILIES, kind[0]), number_of(_KINDS, kind[1])
    flags = flags_of(_OPTIONS, options)
    return opened(
        inner,
        pending,
        lambda tag: native.start(
            inner, "socket", tag, offset=domain, size=number, flags=flags, data=data
        ),
    )


def pack(
    settings: Mapping[StreamOption | NameOption, int | str], group: MulticastGroup | None
) -> bytes:
    """Give the settings of a new socket as the library reads them."""
    data = b"".join(_setting(option, value) for option, value in settings.items())
    if group is None:
        return data
    return data + _packed(_MULTICAST_GROUP, group[1], str(group[0]).encode())


def _setting(option: StreamOption | NameOption, value: int | str) -> bytes:
    if isinstance(value, str):
        name = value.encode()
        if not name:
            raise InvalidInputError
        return _packed(number_of(_NAME_OPTIONS, option), 0, name)
    return _packed(number_of(_STREAM_OPTIONS, option), value, b"")


def _packed(number: int, value: int, name: bytes) -> bytes:
    if not 0 <= value <= _LINGER_OFF:
        raise InvalidInputError
    return struct.pack("<IIQ", number, len(name), value) + name


def opened(
    inner: native.Engine, pending: Pending, submit: Callable[[int], int]
) -> Operation[Socket]:
    """Start an operation that gives a socket."""

    return Operation(inner, pending, submit, _socket(inner, pending), Socket.close)


def _socket(inner: native.Engine, pending: Pending) -> Callable[[native.Completion], Socket]:
    def finish(completion: native.Completion) -> Socket:
        if completion.file is None:
            message = "no socket"
            raise AssertionError(message)
        return Socket(inner, pending, completion.file)

    return finish


@final
class Socket:
    """A socket of an engine, which closes it at the latest.

    `file` is the socket as a file, which reads, writes, polls and closes it too.
    """

    __slots__ = ("_inner", "_pending", "file")

    def __init__(self, inner: native.Engine, pending: Pending, number: int) -> None:
        self._inner = inner
        self._pending = pending
        self.file = File(inner, pending, number)

    @classmethod
    def of(cls, file: File) -> Self:
        """Use a file that is a socket, such as one that `receive_files` gave. Close one of them."""
        return cls(file._inner, file._pending, file.number)  # noqa: SLF001  # pyright: ignore[reportPrivateUsage]

    def _do(
        self, name: str, *, offset: int = 0, size: int = 0, flags: int = 0, data: bytes = b""
    ) -> Operation[None]:
        return Operation(
            self._inner,
            self._pending,
            lambda tag: native.start(
                self._inner,
                name,
                tag,
                file=self.file.number,
                offset=offset,
                size=size,
                flags=flags,
                data=data,
            ),
            lambda _: None,
        )

    def bind(self, address: Address) -> Operation[None]:
        """Give the socket its own address. Port 0 takes a free one: see `local_address`."""
        family, port, number, data = _raw(address)
        return self._do("bind", offset=port, size=number, flags=family, data=data)

    def listen(self, backlog: int = 128) -> Operation[None]:
        """Let the socket take connections, of which at most `backlog` wait.

        The socket must have no other operation, and takes none until this one has ended: BusyError.
        """
        if not 0 <= backlog <= _U32:
            raise InvalidInputError
        return self._do("listen", size=backlog)

    def accept(self) -> Operation[Socket]:
        """Take a connection. If the operation is canceled, no connection stays open."""
        return opened(
            self._inner,
            self._pending,
            lambda tag: native.start(self._inner, "accept", tag, file=self.file.number),
        )

    def accept_stream(self) -> Stream[Socket]:
        """Take connections with one operation until it is closed.

        It fails with BusyError once no further file fits into the engine.
        """
        return Stream(
            self._inner,
            self._pending,
            lambda tag: native.start(
                self._inner, "accept_stream", tag, file=self.file.number, size=WINDOW
            ),
            _socket(self._inner, self._pending),
        )

    def receive_stream(self) -> Stream[bytes]:
        """Receive with one operation until the peer ends. Each item has bytes, or one datagram.

        It needs the setting `stream_buffers`.
        """
        return Stream(
            self._inner,
            self._pending,
            lambda tag: native.start(
                self._inner, "receive_stream", tag, file=self.file.number, size=WINDOW
            ),
            lambda completion: completion.data or b"",
        )

    def connect(self, address: Address) -> Operation[None]:
        """Connect the socket. Close the socket after a failure: its state is unknown.

        A `UnixAddress` needs the quirk `"unix_path_connect_may_block"`.
        """
        family, port, number, data = _raw(address)
        return self._do("connect", offset=port, size=number, flags=family, data=data)

    def receive(self, size: int) -> Operation[bytes]:
        """Receive up to `size` bytes. None mean that the peer of a stream ended sending."""
        if size < 0:
            raise InvalidInputError
        return Operation(
            self._inner,
            self._pending,
            lambda tag: native.start(self._inner, "receive", tag, file=self.file.number, size=size),
            lambda completion: completion.data or b"",
        )

    def send(self, data: Buffer) -> Operation[int]:
        """Send a copy of `data`. The result is the number of bytes, maybe fewer.

        macOS refuses it: use `file.write` there.
        """
        return self._send("send", data)

    def send_zero_copy(self, data: Buffer) -> Operation[int]:
        """Send as `send`, but the kernel reads the library's copy in place.

        The operation ends once the kernel has let go of it. This needs io_uring, or the quirk
        `"copy_zero_copy_send"`, which allows an ordinary send.
        """
        return self._send("send_zero_copy", data)

    def _send(self, name: str, data: Buffer) -> Operation[int]:
        copy = memoryview(data).tobytes()
        return Operation(
            self._inner,
            self._pending,
            lambda tag: native.start(self._inner, name, tag, file=self.file.number, data=copy),
            lambda completion: completion.transferred,
        )

    def send_to(self, data: Buffer, address: Address | None = None) -> Operation[None]:
        """Send a copy of `data` as one datagram to an IPv4 or IPv6 address.

        Without an address it goes to the peer of a connected socket.
        """
        return self._send_to("send_to", data, address)

    def send_to_zero_copy(self, data: Buffer, address: Address | None = None) -> Operation[None]:
        """Send as `send_to`, but without the copy of the kernel, as for `send_zero_copy`."""
        return self._send_to("send_to_zero_copy", data, address)

    def _send_to(self, name: str, data: Buffer, address: Address | None) -> Operation[None]:
        family, port, number, raw = (0, 0, 0, b"") if address is None else _raw(address)
        copy = memoryview(data).tobytes()
        return Operation(
            self._inner,
            self._pending,
            lambda tag: native.start(
                self._inner,
                name,
                tag,
                file=self.file.number,
                offset=port,
                size=number,
                flags=family,
                second=copy,
                data=raw,
            ),
            lambda _: None,
        )

    def send_message(
        self,
        data: Buffer,
        address: Address | None,
        details: SendDetails,
    ) -> Operation[None]:
        """Send as `send_to`, with details."""
        source = details.source
        numbers = [
            details.interface,
            details.segment_size,
            int(details.zero_copy),
            details.transmit_time,
        ]
        if not all(0 <= each <= _LINGER_OFF for each in numbers):
            raise InvalidInputError
        family, port, number, raw = (0, 0, 0, b"") if address is None else _raw(address)
        copy = memoryview(data).tobytes()
        return Operation(
            self._inner,
            self._pending,
            lambda tag: native.start(
                self._inner,
                "send_message",
                tag,
                file=self.file.number,
                offset=port,
                size=number,
                flags=family,
                path=b"" if source is None else str(source).encode(),
                second=copy,
                data=raw,
                files=numbers,
            ),
            lambda _: None,
        )

    def receive_transmit_report(self) -> Operation[TransmitReport | None]:
        """Wait for the time at which a datagram was sent.

        The setting `"transmit reports"` turns that on. The result is `None` for an error of the
        socket instead. Linux.
        """
        return Operation(
            self._inner,
            self._pending,
            lambda tag: native.start(
                self._inner, "receive_transmit_report", tag, file=self.file.number
            ),
            _report,
        )

    def receive_from(self, size: int) -> Operation[Datagram]:
        """Receive up to `size` bytes, at least 1, of one datagram."""
        if size < 0:
            raise InvalidInputError
        return Operation(
            self._inner,
            self._pending,
            lambda tag: native.start(
                self._inner, "receive_from", tag, file=self.file.number, size=size
            ),
            _datagram,
        )

    def send_files(self, files: Iterable[File], marker: int = 0) -> Operation[None]:
        """Send copies of 1 to 16 open files and a byte over a connected Unix-domain socket.

        The files stay open here. Both sides then share the position of a file, and whether a
        socket or pipe waits. Windows refuses it.
        """
        if not 0 <= marker <= _U32:
            raise InvalidInputError
        numbers = [file.number for file in files]
        return Operation(
            self._inner,
            self._pending,
            lambda tag: native.start(
                self._inner,
                "send_files",
                tag,
                file=self.file.number,
                flags=marker,
                files=numbers,
            ),
            lambda _: None,
        )

    def receive_files(self, most: int = 16) -> Operation[ReceivedFiles | None]:
        """Receive one byte and up to `most` files that were sent with it, at most 16.

        The result is `None` at the end of the connection. The engine needs room for `most` more
        files. If more of them come, all are closed: `LimitReachedError`. macOS and Solaris need
        the quirk `"recv_handles_late_cloexec"`. Windows refuses it.
        """
        if not 0 <= most <= _U32:
            raise InvalidInputError
        inner, pending = self._inner, self._pending

        def finish(completion: native.Completion) -> ReceivedFiles | None:
            if completion.value is None:
                return None
            files = [File(inner, pending, number) for number in completion.files]
            return ReceivedFiles(completion.value, files)

        def discard(received: ReceivedFiles | None) -> None:
            if received is not None:
                received.close()

        return Operation(
            inner,
            pending,
            lambda tag: native.start(inner, "receive_files", tag, file=self.file.number, size=most),
            finish,
            discard,
        )

    def set_option_name(self, option: NameOption, name: str) -> Operation[None]:
        """Set an option of an IPv4 or IPv6 stream socket to a name.

        `"congestion"` is of Linux and FreeBSD, and `"tcp stack"` of FreeBSD.
        """
        flags = number_of(_NAME_OPTIONS, option)
        return Operation(
            self._inner,
            self._pending,
            lambda tag: native.start(
                self._inner,
                "set_option_name",
                tag,
                file=self.file.number,
                flags=flags,
                path=name.encode(),
            ),
            lambda _: None,
        )

    def set_option(self, option: StreamOption, value: int | None) -> Operation[None]:
        """Set an option of a stream socket. A system refuses one that it does not have.

        `"no delay"` and `"keep alive"` are 0 or 1. `"linger"` with 0 makes closing reset the
        connection, and `None` undoes that.

        - `"not sent low"`: The unsent bytes below which the socket is ready to write. Linux and
          Apple systems.
        - `"receive low"`: The bytes that make the socket ready to read, at least 1. Not on
          Windows.
        - `"max segment"`: The largest segment in bytes, at least 1. Not on Windows. Apple
          systems want a connected socket.
        - `"ack frequency"`: The segments received before an acknowledgement.
          Windows, where version 11 takes only 1.
        - `"keep alive times"`: Probe an idle connection: the milliseconds before the first
          probe, shifted left by 32 bits, plus those between probes. Windows.
        - `"busy poll"`: The nanoseconds for which a receive polls the queue of the device.
          Linux.
        - `"prefer busy poll"`: Prefer polling to interrupts: 0 or 1. Linux.
        - `"busy poll budget"`: The packets of one poll. Linux.
        - `"max pacing rate"`: The highest rate for sending in bytes per second, where
          0xffffffff is no limit. Linux.
        - `"mark"`: The mark for routing. Linux.
        - `"priority"`: The priority in queues. Linux.
        - `"quick ack"`: Acknowledge at once: 0 or 1. The system may turn it off again. Linux.
        - `"user timeout"`: The nanoseconds for which sent data may stay unacknowledged. 0
          restores the default. Linux.
        - `"thin linear timeouts"`: Retransmit thin streams at a constant interval: 0 or 1.
          Linux.
        - `"cork"`: Hold back partial segments: 0 or 1. 0 sends them. Linux.
        - `"no push"`: Hold back partial segments: 0 or 1. Apple systems.
        - `"connect timeout"`: The nanoseconds after which connecting fails, in whole seconds. 0
          restores the default. Apple systems.
        - `"service type"`: What the traffic is for, a number of `ServiceType`. Apple systems.
        - `"user cookie"`: A number that the firewall can match. FreeBSD.
        - `"vsock buffer"`: The size of the buffer of a VM socket. Linux.
        - `"vsock buffer min"`: The smallest buffer of a VM socket. Linux.
        - `"vsock buffer max"`: The largest buffer of a VM socket. Linux.
        - `"vsock connect timeout"`: The nanoseconds for which connecting a VM socket waits. 0
          restores the default. Linux.
        """
        size = _LINGER_OFF if value is None else value
        if not 0 <= size <= _LINGER_OFF:
            raise InvalidInputError
        return self._do("set_option", flags=number_of(_STREAM_OPTIONS, option), size=size)

    def shutdown(self, direction: Direction) -> Operation[None]:
        """End one or both directions of the connection."""
        return self._do("shutdown", flags=number_of(_DIRECTIONS, direction))

    def local_address(self) -> Address | None:
        """Tell the address of the socket, or `None` for a Unix-domain socket without a name."""
        return _address(self._inner.address(self.file.number, peer=False))

    def peer_address(self) -> Address | None:
        """Tell the address of the peer. NotConnectedError means that there is none."""
        return _address(self._inner.address(self.file.number, peer=True))

    def close(self) -> None:
        """Close the socket. BusyError means that an operation still uses it."""
        self.file.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        self.file.__exit__(kind, error, trace)
