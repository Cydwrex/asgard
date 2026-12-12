"""Background execution of service calls so the interface never freezes.

A :class:`ServiceJob` runs a function in Qt's global thread pool. The function
receives a fresh :class:`Database` (SQLite connections must not cross
threads), a cancellation token and a progress callback. Progress is throttled
to at most 10 updates per second before it crosses into the GUI thread.
"""

from __future__ import annotations

import logging
import time
import traceback
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QObject, QRunnable, QThreadPool, Signal

from asgard.core.errors import AsgardError, RunFailedError
from asgard.core.progress import CancellationToken, ProgressEvent
from asgard.storage.database import Database

_log = logging.getLogger("asgard.jobs")

JobFunction = Callable[[Database, CancellationToken, Callable[[ProgressEvent], None]], Any]

PROGRESS_INTERVAL_S = 0.1


class JobSignals(QObject):
    """Signals emitted from the worker thread (delivered queued to the GUI thread)."""

    progress = Signal(object)  # ProgressEvent
    succeeded = Signal(object)  # return value of the job function
    failed = Signal(str)  # human-readable message
    finished = Signal()  # always emitted last


class ServiceJob(QRunnable):
    """One background job. Keep a reference until ``finished`` fires."""

    def __init__(self, database_path: str, function: JobFunction) -> None:
        super().__init__()
        self.setAutoDelete(False)
        self.signals = JobSignals()
        self.cancel_token = CancellationToken()
        self._database_path = database_path
        self._function = function
        self._last_emit = 0.0

    def cancel(self) -> None:
        """Ask the job to stop at the next safe point."""
        self.cancel_token.cancel()

    def _progress(self, event: ProgressEvent) -> None:
        now = time.monotonic()
        if now - self._last_emit >= PROGRESS_INTERVAL_S:
            self._last_emit = now
            self.signals.progress.emit(event)

    def run(self) -> None:  # executed in a worker thread
        """Run the job function and report the outcome through signals."""
        try:
            with Database(self._database_path) as db:
                result = self._function(db, self.cancel_token, self._progress)
        except RunFailedError as exc:
            _log.warning("run %s failed", exc.run_id, exc_info=exc.__cause__ or exc)
            cause = exc.__cause__
            detail = str(cause) if cause is not None else str(exc)
            self.signals.failed.emit(
                f"Analysis failed and was recorded (run {exc.run_id}): {detail}"
            )
        except (AsgardError, OSError, ValueError) as exc:
            _log.info("job stopped: %s", exc)
            self.signals.failed.emit(str(exc))
        except Exception as exc:  # never let a worker die silently
            _log.exception("internal error in a background job")
            self.signals.failed.emit(
                f"Internal error: {type(exc).__name__}: {exc}\n{traceback.format_exc(limit=5)}"
            )
        else:
            self.signals.succeeded.emit(result)
        finally:
            self.signals.finished.emit()


def start_job(job: ServiceJob, pool: QThreadPool | None = None) -> None:
    """Queue ``job`` on ``pool`` (default: the global pool)."""
    (pool or QThreadPool.globalInstance()).start(job)
