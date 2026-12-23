"""Runs due folder checks in the background while Asgard is open.

Checks use their own job lane, one at a time: they neither wait for the user nor
lock the analysis buttons. A check is not started while an analysis runs, so the two
do not compete for the disk.
"""

from __future__ import annotations

import logging
import sqlite3
import time
from typing import TYPE_CHECKING, Any

from PySide6.QtCore import QObject, QTimer, Signal

from asgard.core.progress import CancellationToken
from asgard.core.timeutil import utc_now
from asgard.gui.workers import ServiceJob, start_job
from asgard.services.monitor_service import MonitorCheck, MonitorService, is_due
from asgard.storage.database import Database
from asgard.storage.repositories import MonitorRow

if TYPE_CHECKING:
    from asgard.gui.context import AppContext

_log = logging.getLogger("asgard.monitoring")

TICK_MS = 10_000
RETRY_AFTER_S = 300.0  # wait after a check that broke off, for example a locked database


class MonitorController(QObject):
    """Schedules the checks and announces their results."""

    checked = Signal(object)  # MonitorCheck, after every finished check
    state_changed = Signal()  # a check started or ended, or the list of monitors changed

    def __init__(self, context: AppContext) -> None:
        super().__init__(context)
        self._context = context
        self._timer = QTimer(self)
        self._timer.setInterval(TICK_MS)
        self._timer.timeout.connect(self.tick)
        self._requested: list[int] = []
        self._job: ServiceJob | None = None
        self._retry_at: dict[int, float] = {}
        self.checking_id: int | None = None
        self.active_count = 0

    def start(self) -> None:
        """Begin watching; overdue folders are checked at the first tick."""
        self._timer.start()
        self.reload()

    def stop(self) -> None:
        """Stop the schedule and cancel a running check."""
        self._timer.stop()
        self.active_count = 0
        self._requested.clear()
        if self._job is not None:
            self._job.cancel()

    def reload(self) -> list[MonitorRow]:
        """Read the monitors again after one was added, changed or removed."""
        monitors = self._load()
        self.active_count = sum(m.enabled for m in monitors)
        self.state_changed.emit()
        return monitors

    def _load(self) -> list[MonitorRow]:
        try:
            with self._context.open_database() as db:
                return MonitorService(db).monitors()
        except sqlite3.Error as exc:  # locked or unreachable: try again at the next tick
            _log.warning("monitors could not be read: %s", exc)
            return []

    def check_now(self, monitor_id: int) -> None:
        """Check one folder as soon as possible, also when it is paused."""
        if monitor_id not in self._requested:
            self._requested.append(monitor_id)
        self.tick()

    def tick(self) -> None:
        """Start the next requested or due check unless something is running."""
        if self._job is not None or self._context.busy:
            return
        if self._requested:
            self._start(self._requested.pop(0))
            return
        now = utc_now()
        clock = time.monotonic()
        due = [
            m for m in self._load() if is_due(m, now) and self._retry_at.get(m.id, 0.0) <= clock
        ]
        if due:  # the one that has waited longest first
            self._start(min(due, key=lambda m: m.last_checked_at or "").id)

    def _start(self, monitor_id: int) -> None:
        settings = self._context.settings

        def work(db: Database, cancel: CancellationToken, _progress: Any) -> MonitorCheck | None:
            service = MonitorService(db, None, settings.scan_options(), settings.compare_options())
            return service.check(monitor_id, cancel=cancel)

        job = ServiceJob(self._context.database_path, work)
        job.signals.succeeded.connect(self._succeeded)
        job.signals.failed.connect(self._failed)
        job.signals.finished.connect(self._finished)
        self._job = job
        self.checking_id = monitor_id
        self.state_changed.emit()
        start_job(job)

    def _succeeded(self, check: MonitorCheck | None) -> None:
        if check is not None:
            self.checked.emit(check)

    def _failed(self, message: str) -> None:
        _log.warning("folder check stopped: %s", message)
        if self.checking_id is not None:
            self._retry_at[self.checking_id] = time.monotonic() + RETRY_AFTER_S

    def _finished(self) -> None:
        self._job = None
        self.checking_id = None
        self.state_changed.emit()
        if self._timer.isActive():
            QTimer.singleShot(0, self.tick)  # more folders may be due
