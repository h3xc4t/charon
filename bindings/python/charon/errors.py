"""One exception for each kind of failure."""

from typing import Literal

type Effect = Literal["none", "partial", "partial_loss", "committed", "uncertain"]


class CharonError(Exception):
    """An operation failed. Its attributes tell what it did before that."""

    os_code: int
    """The code of the operating system, or 0."""
    effect: Effect
    transferred: int
    """Bytes that moved."""
    lost: int
    """Bytes that were taken from their source and are gone."""

    def __init__(
        self, os_code: int = 0, *, effect: Effect = "none", transferred: int = 0, lost: int = 0
    ) -> None:
        super().__init__(f"system code {os_code}" if os_code else "")
        self.os_code = os_code
        self.effect = effect
        self.transferred = transferred
        self.lost = lost


class CanceledError(CharonError):
    """A cancellation stopped the operation, or the engine is shutting down."""


class TimedOutError(CharonError):
    """The time limit passed."""


class WouldBlockError(CharonError):
    """See ErrorKind::WouldBlock in charon."""


class InterruptedError(CharonError):
    """See ErrorKind::Interrupted in charon."""


class NotFoundError(CharonError):
    """There is no such file or operation."""


class PermissionDeniedError(CharonError):
    """See ErrorKind::PermissionDenied in charon."""


class BadDescriptorError(CharonError):
    """The file is closed, or not open for this."""


class InvalidInputError(CharonError):
    """See ErrorKind::InvalidInput in charon."""


class BusyError(CharonError):
    """The engine is full, or an operation still uses the file."""


class UnsupportedError(CharonError):
    """This system or engine cannot do it."""


class BrokenPipeError(CharonError):
    """See ErrorKind::BrokenPipe in charon."""


class ConnectionRefusedError(CharonError):
    """See ErrorKind::ConnectionRefused in charon."""


class ConnectionResetError(CharonError):
    """See ErrorKind::ConnectionReset in charon."""


class ConnectionAbortedError(CharonError):
    """See ErrorKind::ConnectionAborted in charon."""


class NotConnectedError(CharonError):
    """See ErrorKind::NotConnected in charon."""


class AddressInUseError(CharonError):
    """See ErrorKind::AddressInUse in charon."""


class AddressNotAvailableError(CharonError):
    """See ErrorKind::AddressNotAvailable in charon."""


class AlreadyExistsError(CharonError):
    """See ErrorKind::AlreadyExists in charon."""


class NotADirectoryError(CharonError):
    """See ErrorKind::NotADirectory in charon."""


class IsADirectoryError(CharonError):
    """See ErrorKind::IsADirectory in charon."""


class DirectoryNotEmptyError(CharonError):
    """See ErrorKind::DirectoryNotEmpty in charon."""


class CrossesDevicesError(CharonError):
    """See ErrorKind::CrossesDevices in charon."""


class TryAgainError(CharonError):
    """See ErrorKind::TryAgain in charon."""


class OutOfMemoryError(CharonError):
    """See ErrorKind::OutOfMemory in charon."""


class LimitReachedError(CharonError):
    """See ErrorKind::LimitReached in charon."""


class BadAddressError(CharonError):
    """See ErrorKind::BadAddress in charon."""


class InvalidDataError(CharonError):
    """See ErrorKind::InvalidData in charon."""


class FenceFailedError(CharonError):
    """See ErrorKind::FenceFailed in charon."""


class OtherError(CharonError):
    """See ErrorKind::Other in charon."""


class ClosedError(CharonError):
    """The engine is closed."""


_KINDS: dict[str, type[CharonError]] = {
    "Canceled": CanceledError,
    "TimedOut": TimedOutError,
    "WouldBlock": WouldBlockError,
    "Interrupted": InterruptedError,
    "NotFound": NotFoundError,
    "PermissionDenied": PermissionDeniedError,
    "BadDescriptor": BadDescriptorError,
    "InvalidInput": InvalidInputError,
    "Busy": BusyError,
    "Unsupported": UnsupportedError,
    "BrokenPipe": BrokenPipeError,
    "ConnectionRefused": ConnectionRefusedError,
    "ConnectionReset": ConnectionResetError,
    "ConnectionAborted": ConnectionAbortedError,
    "NotConnected": NotConnectedError,
    "AddressInUse": AddressInUseError,
    "AddressNotAvailable": AddressNotAvailableError,
    "AlreadyExists": AlreadyExistsError,
    "NotADirectory": NotADirectoryError,
    "IsADirectory": IsADirectoryError,
    "DirectoryNotEmpty": DirectoryNotEmptyError,
    "CrossesDevices": CrossesDevicesError,
    "TryAgain": TryAgainError,
    "OutOfMemory": OutOfMemoryError,
    "LimitReached": LimitReachedError,
    "BadAddress": BadAddressError,
    "InvalidData": InvalidDataError,
    "FenceFailed": FenceFailedError,
    "Other": OtherError,
    "Closed": ClosedError,
}


def make(
    kind: str,
    os_code: int = 0,
    *,
    effect: Effect = "none",
    transferred: int = 0,
    lost: int = 0,
) -> CharonError:
    """Make the exception for a kind. One that is newer than this package is OtherError."""
    error = _KINDS.get(kind, OtherError)
    return error(os_code, effect=effect, transferred=transferred, lost=lost)
