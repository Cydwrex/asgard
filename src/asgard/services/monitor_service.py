"""Folder monitoring: check a folder again and again against a baseline.

The schedule itself lives in the GUI (``asgard.gui.monitoring``); this service knows
which folders are watched, performs one check and decides what is news:

* Content counts (added, modified, deleted, unreadable). Changes of only time stamps
  or permissions do not raise an alert; File Integrity shows them.
* The same differences are reported once, not at every check. A further change, or
  the return to the recorded state, is news again.
* Only a check with news stores a run (sealed, like every comparison) and an audit
  entry. The others just update the time of the last check.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any

from asgard.core.canonical import canonical_json, sha256_hex
from asgard.core.diff_engine import ChangeItem, CompareOptions, ComparisonResult
from asgard.core.enums import ChangeType, ReadStatus, RunStatus
from asgard.core.errors import AsgardError, FileAccessError
from asgard.core.ports import PlatformAdapter
from asgard.core.progress import CancellationToken, ProgressCallback, no_progress
from asgard.core.timeutil import utc_now_iso
from asgard.core.walker import ScanOptions
from asgard.services.integrity_service import IntegrityService
from asgard.storage.audit import AuditEvent, AuditLog
from asgard.storage.database import Database
from asgard.storage.repositories import (
    ChangeItemRepository,
    FileRecordRepository,
    MonitorRepository,
    MonitorRow,
    StoredChange,
)

INTERVALS_MINUTES = (1, 5, 15, 30, 60, 360, 1440)
DEFAULT_INTERVAL_MINUTES = 15
ALERT_CHANGES = (ChangeType.ADDED, ChangeType.MODIFIED, ChangeType.DELETED, ChangeType.ERROR)


class MonitorStatus(StrEnum):
    """State of a monitored folder after its last check."""

    UNCHANGED = "unchanged"
    CHANGED = "changes_found"
    UNAVAILABLE = "unavailable"  # folder missing or not readable (unplugged drive?)
    FAILED = "failed"  # the check itself failed, for example a damaged baseline


@dataclass(frozen=True, slots=True)
class MonitorCheck:
    """Outcome of one check."""

    monitor: MonitorRow
    status: MonitorStatus
    counts: dict[str, int]
    is_news: bool  # tell the user
    run_id: str | None  # the run stored by this check, if any
    detail: str = ""


def alert_items(comparison: ComparisonResult) -> list[ChangeItem]:
    """The differences worth an alert.

    What was already unreadable when the state was recorded cannot be watched; it is
    reported when the folder is added, not at every check.
    """
    return [i for i in comparison.items if i.change_type in ALERT_CHANGES and _comparable(i)]


def _comparable(item: ChangeItem) -> bool:
    if item.change_type is not ChangeType.ERROR:
        return True
    if item.old is not None:
        return item.old.read_status is not ReadStatus.ERROR
    return item.new is not None and item.new.read_status is ReadStatus.ERROR


def differences_digest(comparison: ComparisonResult) -> str | None:
    """Identifies a set of content differences; ``None`` when there are none."""
    rows = [
        [
            i.rel_path,
            i.change_type.value,
            None if i.new is None else {a.value: h for a, h in i.new.hashes.items()},
            None if i.new is None else i.new.symlink_target,
            None if i.new is None else i.new.entry_type.value,
        ]
        for i in alert_items(comparison)
    ]
    return sha256_hex(canonical_json(rows)) if rows else None


def is_due(monitor: MonitorRow, now: datetime) -> bool:
    """True when an enabled monitor should be checked."""
    if not monitor.enabled:
        return False
    if monitor.last_checked_at is None:
        return True
    last = datetime.fromisoformat(monitor.last_checked_at)
    # A last check "in the future" means the clock was set back: do not wait for it.
    return last > now or now - last >= timedelta(minutes=monitor.interval_minutes)


class MonitorService:
    """Add, check and change monitored folders."""

    def __init__(
        self,
        db: Database,
        adapter: PlatformAdapter | None = None,
        scan_options: ScanOptions | None = None,
        compare_options: CompareOptions | None = None,
    ) -> None:
        self._db = db
        self._audit = AuditLog(db)
        self._monitors = MonitorRepository(db, self._audit)
        self._integrity = IntegrityService(db, adapter, scan_options, compare_options)

    def monitors(self) -> list[MonitorRow]:
        """All monitored folders."""
        return self._monitors.list()

    def add(
        self,
        root: str | os.PathLike[str],
        interval_minutes: int = DEFAULT_INTERVAL_MINUTES,
        *,
        cancel: CancellationToken | None = None,
        progress: ProgressCallback = no_progress,
    ) -> int | None:
        """Record the folder's current state and watch it from now on.

        Returns the monitor id, or ``None`` when the first scan was cancelled.
        """
        if interval_minutes < 1:
            raise ValueError("the interval must be at least one minute")
        folder = os.path.abspath(os.fspath(root))
        if not os.path.isdir(folder):
            raise ValueError(f"{folder} is not a folder")
        real = os.path.realpath(folder)
        if any(os.path.realpath(m.root_path) == real for m in self.monitors()):
            raise ValueError(f"{folder} is already monitored")
        if _contains(real, os.path.realpath(self._db.path)):
            raise ValueError(
                f"{folder} contains Asgard's own database, which changes at every check; "
                "choose a folder below it"
            )
        run_id = self._record_state(folder, cancel, progress)
        return None if run_id is None else self._monitors.add(folder, run_id, interval_minutes)

    def _record_state(
        self, folder: str, cancel: CancellationToken | None, progress: ProgressCallback
    ) -> str | None:
        name = f"Monitoring: {os.path.basename(folder) or folder}"
        outcome = self._integrity.create_baseline(folder, name, cancel=cancel, progress=progress)
        return None if outcome.run.status is RunStatus.CANCELLED else outcome.run.run_id

    def check(
        self,
        monitor_id: int,
        *,
        cancel: CancellationToken | None = None,
        progress: ProgressCallback = no_progress,
    ) -> MonitorCheck | None:
        """Check one folder now; ``None`` if it is no longer monitored.

        Problems with the folder become a status; only a cancellation is raised.
        """
        monitor = self._monitors.get(monitor_id)
        if monitor is None:
            return None
        digests: list[str | None] = []

        def news(comparison: ComparisonResult) -> bool:
            digests.append(differences_digest(comparison))
            return digests[0] is not None and digests[0] != monitor.last_diff_digest

        try:
            found = self._integrity.check_baseline(
                monitor.baseline_run_id, news, parameters={"monitor_id": monitor_id},
                cancel=cancel, progress=progress,
            )  # fmt: skip
        except FileAccessError as exc:
            return self._problem(monitor, MonitorStatus.UNAVAILABLE, f"[{exc.code}] {exc.message}")
        except AsgardError as exc:
            if cancel is not None and cancel.cancelled:
                raise
            return self._problem(monitor, MonitorStatus.FAILED, str(exc))
        items = alert_items(found.comparison)
        counts = {t.value: sum(i.change_type is t for i in items) for t in ALERT_CHANGES}
        status = MonitorStatus.UNCHANGED if digests[0] is None else MonitorStatus.CHANGED
        run_id = None if found.run is None else found.run.run_id
        back_to_normal = status is MonitorStatus.UNCHANGED and monitor.last_status not in (
            None, MonitorStatus.UNCHANGED.value,
        )  # fmt: skip
        values: dict[str, Any] = {"last_diff_digest": digests[0]}
        if run_id is not None or digests[0] is None:
            values["last_run_id"] = run_id
        is_news = run_id is not None or back_to_normal
        return self._finish(monitor, status, counts, values, is_news, run_id)

    def _problem(self, monitor: MonitorRow, status: MonitorStatus, detail: str) -> MonitorCheck:
        # The known differences stay stored: when the folder returns with the same ones,
        # that is not news.
        return self._finish(
            monitor, status, monitor.last_counts, {}, monitor.last_status != status, None, detail
        )

    def _finish(
        self,
        monitor: MonitorRow,
        status: MonitorStatus,
        counts: dict[str, int],
        values: dict[str, Any],
        is_news: bool,
        run_id: str | None,
        detail: str = "",
    ) -> MonitorCheck:
        now = self._monitors.get(monitor.id)
        if now is None or now.baseline_run_id != monitor.baseline_run_id:
            # Removed, or a new state was accepted, while this check ran: its result is moot.
            return MonitorCheck(monitor, status, counts, False, run_id, detail)
        self._monitors.update(
            monitor.id,
            {**values, "last_checked_at": utc_now_iso(), "last_status": status.value,
             "last_counts_json": canonical_json(counts)},
            AuditEvent.MONITOR_ALERT if is_news else None,
            {"status": status.value, "root_path": monitor.root_path, "counts": counts,
             "run_id": run_id, "detail": detail},
        )  # fmt: skip
        return MonitorCheck(monitor, status, counts, is_news, run_id, detail)

    def unreadable(self, monitor_id: int) -> int:
        """Entries that were unreadable when the state was recorded; they are not watched."""
        monitor = self._monitors.get(monitor_id)
        if monitor is None:
            return 0
        records = FileRecordRepository(self._db, self._audit).list_for_run(monitor.baseline_run_id)
        return sum(r.read_status is ReadStatus.ERROR for r in records)

    def changes(self, monitor: MonitorRow) -> list[StoredChange]:
        """The current content differences of a monitored folder."""
        if monitor.last_run_id is None:
            return []
        files = FileRecordRepository(self._db, self._audit)
        old = {f.rel_path: f for f in files.list_for_run(monitor.baseline_run_id)}
        new = {f.rel_path: f for f in files.list_for_run(monitor.last_run_id)}
        stored = ChangeItemRepository(self._db).list_for_run(monitor.last_run_id)
        return [
            c
            for c in stored
            if c.change_type in ALERT_CHANGES
            and _comparable(
                ChangeItem(c.rel_path, c.change_type, old.get(c.rel_path), new.get(c.rel_path))
            )
        ]

    def accept(
        self,
        monitor_id: int,
        *,
        cancel: CancellationToken | None = None,
        progress: ProgressCallback = no_progress,
    ) -> bool:
        """Record the folder's present state as the new normal; ``False`` if cancelled."""
        monitor = self._monitors.get(monitor_id)
        if monitor is None:
            return False
        run_id = self._record_state(monitor.root_path, cancel, progress)
        if run_id is None:
            return False
        self._monitors.update(
            monitor_id,
            {"baseline_run_id": run_id, "last_checked_at": utc_now_iso(),
             "last_status": MonitorStatus.UNCHANGED.value, "last_counts_json": None,
             "last_diff_digest": None, "last_run_id": None},
            AuditEvent.MONITOR_CHANGED,
            {"action": "accepted", "old_baseline_run_id": monitor.baseline_run_id,
             "baseline_run_id": run_id},
        )  # fmt: skip
        return True

    def set_enabled(self, monitor_id: int, enabled: bool) -> None:
        """Pause or resume a monitor."""
        self._monitors.update(
            monitor_id, {"enabled": int(enabled)}, AuditEvent.MONITOR_CHANGED,
            {"action": "resumed" if enabled else "paused"},
        )  # fmt: skip

    def remove(self, monitor_id: int) -> None:
        """Stop watching a folder; recorded analyses stay in the history."""
        self._monitors.remove(monitor_id)


def _contains(folder: str, path: str) -> bool:
    try:
        return os.path.commonpath([folder, path]) == os.path.commonpath([folder])
    except ValueError:  # different drives on Windows
        return False
