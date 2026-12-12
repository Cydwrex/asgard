"""Cancellation and progress reporting, independent of any GUI toolkit.

The GUI wraps these in Qt signals; the core only sees plain callables.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass

from asgard.core.errors import OperationCancelledError


class CancellationToken:
    """Thread-safe flag a worker checks regularly to stop early."""

    def __init__(self) -> None:
        self._event = threading.Event()

    def cancel(self) -> None:
        """Request cancellation."""
        self._event.set()

    @property
    def cancelled(self) -> bool:
        """True once :meth:`cancel` has been called."""
        return self._event.is_set()

    def raise_if_cancelled(self) -> None:
        """Raise :class:`OperationCancelledError` if cancellation was requested."""
        if self._event.is_set():
            raise OperationCancelledError("operation cancelled by user")


@dataclass(frozen=True, slots=True)
class ProgressEvent:
    """Snapshot of progress. ``total_*`` is ``None`` when unknown."""

    entries_done: int
    bytes_done: int
    current_path: str
    total_entries: int | None = None


ProgressCallback = Callable[[ProgressEvent], None]


def no_progress(_event: ProgressEvent) -> None:
    """Default progress callback that does nothing."""
