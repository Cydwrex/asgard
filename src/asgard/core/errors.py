"""Exception hierarchy. Every error raised on purpose by Asgard is an ``AsgardError``."""

from __future__ import annotations


class AsgardError(Exception):
    """Base class for all Asgard errors."""


class FileAccessError(AsgardError):
    """A file or directory could not be read.

    ``code`` is a short, stable identifier stored in the database
    (for example ``PERMISSION_DENIED`` or ``CHANGED_DURING_READ``).
    """

    def __init__(self, path: str, code: str, message: str) -> None:
        super().__init__(f"{path}: [{code}] {message}")
        self.path = path
        self.code = code
        self.message = message


class UnsupportedOnPlatformError(AsgardError):
    """The requested feature does not exist on the current operating system."""


class OptionalDependencyMissingError(AsgardError):
    """An optional package (for example yara-python) is not installed."""

    def __init__(self, package: str, feature: str) -> None:
        super().__init__(f"{feature} requires the optional package '{package}'")
        self.package = package
        self.feature = feature


class IntegrityViolationError(AsgardError):
    """Stored data failed an integrity check (hash chain, row hash, sealed run)."""


class OperationCancelledError(AsgardError):
    """The user cancelled a long-running operation."""


class RunFailedError(AsgardError):
    """An analysis run failed; it was recorded as FAILED and sealed under ``run_id``."""

    def __init__(self, run_id: str, message: str) -> None:
        super().__init__(f"run {run_id} failed: {message}")
        self.run_id = run_id


class NotRegularFileError(OSError):
    """A path that should be a regular file is (or became) a link, FIFO, device or folder."""
