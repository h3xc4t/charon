"""The settings of an engine."""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal, TypedDict

from charon.errors import InvalidInputError

if TYPE_CHECKING:
    from collections.abc import Iterable
    from datetime import timedelta

type Quirk = Literal[
    "leak_unreleased_zero_copy",
    "signal_wait_may_block",
    "console_end_notify_only",
    "console_interrupt_may_never_come",
    "dns_may_block",
    "lazy_commit",
    "map_may_lose_granules",
    "open_may_modify_at_fd_limit",
    "reserve_may_allocate_at_size_limit",
    "raw_control_may_block",
    "unix_path_connect_may_block",
    "recv_handles_late_cloexec",
    "windows_socket_transfer_may_leak",
    "decommit_may_lose_granules",
    "clamp_ring_entries",
    "copy_zero_copy_send",
    "copy_across_filesystems",
    "pool_may_wait",
    "mem_advise_rounds_out",
    "windows_discard_may_keep_bytes",
    "windows_populate_may_fault_later",
    "watch_misses_truncation",
    "alertable_waits",
    "offload_may_block",
]
type Backend = Literal[
    "inline",
    "linux_io_uring",
    "linux_epoll",
    "linux_libaio",
    "win_ioring",
    "win_rio",
    "win_iocp",
    "win_apc",
    "darwin_kqueue",
    "darwin_posix_aio",
    "bsd_kqueue",
    "bsd_kernel_aio",
    "solaris_event_ports",
    "solaris_devpoll",
    "redox_event",
    "posix_poll",
    "cpu_bound",
    "blocking_pool",
]


class Settings(TypedDict, total=False):
    """What `Engine` takes."""

    capacity: int
    """The most operations that run at once, and the most open files. 256 by default."""
    workers: int
    """The number of threads for calls that block. 4 by default."""
    quirks: Iterable[Quirk]
    """What the engine may do that it refuses by default. docs/quirks.md of charon explains each."""
    backends: Iterable[Backend]
    """What the engine may use of what the system has. All by default."""
    ring_entries: int
    """The submission entries of Linux io_uring. 256 by default."""
    elastic_workers: int
    """The number of threads that the engine may add under load."""
    elastic_idle: timedelta
    """How long such a thread waits for work before it ends. 10 seconds by default."""
    release_grace: timedelta
    """The longest wait of `close` under `leak_unreleased_zero_copy`. 5 seconds by default."""
    stream_buffers: int
    """The buffers for `Socket.receive_stream` and `File.read_stream`, a power of two up to 32768.
    By default the engine has no such streams."""
    stream_buffer_size: int
    """The size of each. 4096 bytes by default."""


def positive(number: int) -> int:
    """The native module takes the default for 0, so an explicit 0 must not get there."""
    if number == 0:
        raise InvalidInputError
    return number


def milliseconds(time: timedelta | None) -> int:
    """The number for the native module, where 0 takes the default."""
    if time is None:
        return 0
    if time.days < 0:
        raise InvalidInputError
    return max(1, round(time.total_seconds() * 1000))
