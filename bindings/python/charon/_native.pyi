from collections.abc import Buffer, Callable
from datetime import timedelta
from pathlib import Path
from typing import Literal, Self, final

__all__ = ["Completion", "Engine", "Metadata", "Word", "block_signals", "compute", "start"]

@final
class Metadata:
    @property
    def kind(
        self,
    ) -> (
        Literal[
            "file",
            "directory",
            "symlink",
            "fifo",
            "socket",
            "character device",
            "block device",
            "other",
        ]
        | None
    ): ...
    @property
    def permissions(self) -> int | None: ...
    @property
    def size(self) -> int | None: ...
    @property
    def links(self) -> int | None: ...
    @property
    def inode(self) -> int | None: ...
    @property
    def modified(self) -> tuple[int, int] | None: ...

@final
class Completion:
    @property
    def tag(self) -> int: ...
    @property
    def outcome(self) -> Literal["completed", "canceled", "failed"]: ...
    @property
    def effect(self) -> Literal["none", "partial", "committed", "uncertain"]: ...
    @property
    def transferred(self) -> int: ...
    @property
    def lost(self) -> int: ...
    @property
    def error(self) -> tuple[str, int] | None: ...
    @property
    def data(self) -> bytes | None: ...
    @property
    def parts(self) -> list[bytes] | None: ...
    @property
    def file(self) -> int | None: ...
    @property
    def second(self) -> int | None: ...
    @property
    def files(self) -> list[int]: ...
    @property
    def addresses(self) -> list[tuple[int, int, int, bytes]]: ...
    @property
    def metadata(self) -> Metadata | None: ...
    @property
    def child(self) -> tuple[int, int] | None: ...
    @property
    def signal(self) -> tuple[int, bool, int, int, int, int, int] | None: ...
    @property
    def value(self) -> int | None: ...
    @property
    def more(self) -> bool: ...

@final
class Engine:
    def __new__(
        cls,
        *,
        capacity: int,
        workers: int,
        quirks: list[str],
        backends: list[str],
        ring_entries: int,
        elastic_workers: int,
        elastic_idle_ms: int,
        release_grace_ms: int,
        stream_buffers: int,
        stream_buffer_size: int,
    ) -> Engine: ...
    def supports(self, name: str) -> bool: ...
    def open(
        self,
        path: Path,
        read: bool,
        write: bool,
        create: bool,
        truncate: bool,
        exclusive: bool,
    ) -> int: ...
    def pipe_server(self, name: str, read: bool, write: bool, first: bool) -> int: ...
    def close(self, file: int) -> None: ...
    def signal(self, child: int, number: int) -> None: ...
    def release(self, child: int) -> None: ...
    def reserve(self, granule: int, count: int, kind: int) -> int: ...
    def read(self, file: int, offset: int | None, size: int, tag: int) -> int: ...
    def write(self, file: int, offset: int | None, data: Buffer, tag: int) -> int: ...
    def read_vectored(self, file: int, offset: int | None, sizes: list[int], tag: int) -> int: ...
    def write_vectored(
        self, file: int, offset: int | None, parts: list[Buffer], tag: int
    ) -> int: ...
    def copy_range(
        self,
        source: int,
        source_offset: int | None,
        file: int,
        offset: int | None,
        size: int,
        tag: int,
    ) -> int: ...
    def splice(
        self,
        source: int,
        source_offset: int | None,
        file: int,
        offset: int | None,
        size: int,
        tag: int,
    ) -> int: ...
    def transfer(
        self,
        source: int,
        source_offset: int | None,
        file: int,
        offset: int | None,
        size: int,
        tag: int,
    ) -> int: ...
    def tee(self, source: int, file: int, size: int, tag: int) -> int: ...
    def direct_alignment(self, file: int) -> list[int]: ...
    def address(self, socket: int, peer: bool) -> tuple[int, int, int, bytes]: ...
    def sleep(self, time: timedelta, tag: int) -> int: ...
    def word_wait(self, word: Word, expected: int, tag: int) -> int: ...
    def word_wake(self, word: Word, most: int, tag: int) -> int: ...
    def offload(self, function: Callable[[], object], tag: int) -> int: ...
    def cancel(self, operation: int) -> None: ...
    def stream_credit(self, operation: int, items: int) -> None: ...
    def wait(self, limit: timedelta | None) -> Completion | None: ...
    def shutdown(self) -> None: ...

@final
class Word:
    def __new__(cls, value: int) -> Self: ...
    @property
    def value(self) -> int: ...
    @value.setter
    def value(self, value: int) -> None: ...
    def add(self, number: int) -> int: ...

def block_signals(numbers: list[int]) -> None: ...
def compute(
    engine: Engine,
    name: str,
    tag: int,
    algorithm: int,
    *,
    der: bool,
    number: int,
    data: bytes,
    key: bytes,
    nonce: bytes,
    associated: bytes,
    info: bytes,
    signature: bytes,
) -> int: ...
def start(
    engine: Engine,
    name: str,
    tag: int,
    *,
    file: int = 0,
    directory: int = 0,
    path: bytes = ...,
    second: bytes = ...,
    offset: int = 0,
    size: int = 0,
    flags: int = 0,
    data: bytes = ...,
    files: list[int] = ...,
    environment: bytes = ...,
) -> int: ...
