"""Folder monitoring: what counts as news, what is stored, what survives trouble."""

from __future__ import annotations

import os
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from asgard.core.enums import RunType
from asgard.services.monitor_service import MonitorCheck, MonitorService, MonitorStatus, is_due
from asgard.storage.audit import AuditLog
from asgard.storage.database import Database
from asgard.storage.repositories import RunRepository
from asgard.storage.verify import verify_database


def _runs(db: Database) -> int:
    return len(RunRepository(db, AuditLog(db)).list_recent(1000, RunType.INTEGRITY_COMPARE))


def _check(service: MonitorService, monitor_id: int) -> MonitorCheck:
    check = service.check(monitor_id)
    assert check is not None
    return check


@pytest.fixture
def service(db: Database) -> MonitorService:
    return MonitorService(db)


@pytest.fixture
def monitor_id(service: MonitorService, sample_tree: Path) -> int:
    found = service.add(sample_tree, 5)
    assert found is not None
    return found


def test_changes_are_reported_once(
    service: MonitorService, monitor_id: int, sample_tree: Path, db: Database
) -> None:
    quiet = _check(service, monitor_id)
    assert (quiet.status, quiet.is_news, quiet.run_id) == (MonitorStatus.UNCHANGED, False, None)
    assert _runs(db) == 0  # an uneventful check leaves no run behind

    (sample_tree / "a.txt").write_bytes(b"changed")
    (sample_tree / "empty.txt").unlink()
    (sample_tree / "new.txt").write_bytes(b"new")
    first = _check(service, monitor_id)
    assert first.is_news and first.status is MonitorStatus.CHANGED
    assert first.counts == {"added": 1, "modified": 1, "deleted": 1, "error": 0}
    changes = service.changes(service.monitors()[0])
    assert {c.rel_path: c.change_type.value for c in changes} == {
        "a.txt": "modified",
        "empty.txt": "deleted",
        "new.txt": "added",
    }

    again = _check(service, monitor_id)
    assert again.status is MonitorStatus.CHANGED and not again.is_news
    assert _runs(db) == 1
    assert service.monitors()[0].last_run_id == first.run_id

    (sample_tree / "new.txt").write_bytes(b"newer")  # same file, further change
    assert _check(service, monitor_id).is_news
    assert _runs(db) == 2
    assert verify_database(db).ok


def test_return_to_the_recorded_state_is_news(
    service: MonitorService, monitor_id: int, sample_tree: Path
) -> None:
    (sample_tree / "x.txt").write_bytes(b"x")
    _check(service, monitor_id)
    (sample_tree / "x.txt").unlink()
    back = _check(service, monitor_id)
    assert back.is_news and back.status is MonitorStatus.UNCHANGED
    assert service.changes(service.monitors()[0]) == []
    assert not _check(service, monitor_id).is_news


def test_time_stamps_alone_are_not_news(
    service: MonitorService, monitor_id: int, sample_tree: Path
) -> None:
    os.utime(sample_tree / "a.txt", (1, 1))
    check = _check(service, monitor_id)
    assert check.status is MonitorStatus.UNCHANGED and not check.is_news


def test_accepting_changes_makes_them_the_new_normal(
    service: MonitorService, monitor_id: int, sample_tree: Path
) -> None:
    (sample_tree / "a.txt").write_bytes(b"changed")
    _check(service, monitor_id)
    assert service.accept(monitor_id)
    assert _check(service, monitor_id).status is MonitorStatus.UNCHANGED
    (sample_tree / "a.txt").write_bytes(b"alpha")  # the old content is now the change
    assert _check(service, monitor_id).is_news


def test_missing_folder_is_not_reported_as_deleted_files(
    service: MonitorService, monitor_id: int, sample_tree: Path, tmp_path: Path, db: Database
) -> None:
    away = tmp_path / "away"
    shutil.move(sample_tree, away)
    first = _check(service, monitor_id)
    assert first.status is MonitorStatus.UNAVAILABLE and first.is_news
    assert not _check(service, monitor_id).is_news
    assert _runs(db) == 0
    shutil.move(away, sample_tree)
    back = _check(service, monitor_id)
    assert back.status is MonitorStatus.UNCHANGED and back.is_news


def test_damaged_baseline_is_a_failure_not_unchanged(
    service: MonitorService, monitor_id: int, db: Database
) -> None:
    db.conn.execute("DROP TRIGGER file_records_sealed_update")
    db.conn.execute("UPDATE file_records SET sha256 = 'forged' WHERE rel_path = 'a.txt'")
    check = _check(service, monitor_id)
    assert check.status is MonitorStatus.FAILED and check.is_news
    assert "integrity check" in check.detail


def test_entries_unreadable_from_the_start_are_not_news(
    sample_tree: Path, db: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    from asgard.platform import get_platform_adapter

    adapter = get_platform_adapter()
    blocked = {"b.bin"}
    real_open = type(adapter).open_readonly

    def open_readonly(self: object, path: str) -> object:
        if os.path.basename(path) in blocked:
            raise PermissionError(13, "Permission denied")
        return real_open(self, path)  # type: ignore[arg-type]

    monkeypatch.setattr(type(adapter), "open_readonly", open_readonly)
    service = MonitorService(db, adapter)
    monitor_id = service.add(sample_tree, 5)
    assert monitor_id is not None
    assert service.unreadable(monitor_id) == 1
    assert _check(service, monitor_id).status is MonitorStatus.UNCHANGED
    blocked.add("a.txt")  # becomes unreadable later: that is news
    check = _check(service, monitor_id)
    assert check.is_news and check.counts["error"] == 1
    assert [c.rel_path for c in service.changes(service.monitors()[0])] == ["a.txt"]


def test_add_refuses_what_cannot_be_watched(
    service: MonitorService, monitor_id: int, sample_tree: Path, tmp_path: Path
) -> None:
    with pytest.raises(ValueError, match="already monitored"):
        service.add(sample_tree)
    with pytest.raises(ValueError, match="not a folder"):
        service.add(sample_tree / "a.txt")
    with pytest.raises(ValueError, match="own database"):
        service.add(tmp_path)  # holds asgard.db
    with pytest.raises(ValueError, match="at least one minute"):
        service.add(sample_tree / "sub", 0)


def test_pause_remove_and_audit(service: MonitorService, monitor_id: int, db: Database) -> None:
    service.set_enabled(monitor_id, False)
    late = datetime.now(UTC) + timedelta(days=2)
    assert not is_due(service.monitors()[0], late)
    service.set_enabled(monitor_id, True)
    monitor = service.monitors()[0]
    assert is_due(monitor, late)
    assert not is_due(monitor, datetime.now(UTC))
    assert is_due(monitor, datetime.now(UTC) - timedelta(days=1))  # clock was set back
    service.remove(monitor_id)
    assert service.monitors() == [] and service.check(monitor_id) is None
    events = [e.event_type for e in AuditLog(db).entries() if e.event_type.startswith("MONITOR")]
    assert events == ["MONITOR_ADDED", "MONITOR_CHANGED", "MONITOR_CHANGED", "MONITOR_REMOVED"]
    assert verify_database(db).ok


def test_a_check_of_an_outdated_state_is_dropped(
    service: MonitorService, monitor_id: int, sample_tree: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The user accepts changes while a check is still running."""
    (sample_tree / "a.txt").write_bytes(b"changed")
    integrity = service._integrity
    real = integrity.check_baseline

    def slow(*args: object, **kwargs: object) -> object:
        found = real(*args, **kwargs)  # type: ignore[arg-type]
        monkeypatch.setattr(integrity, "check_baseline", real)
        service.accept(monitor_id)
        return found

    monkeypatch.setattr(integrity, "check_baseline", slow)
    assert not _check(service, monitor_id).is_news
    monitor = service.monitors()[0]
    assert monitor.last_status == "unchanged" and monitor.last_diff_digest is None


def test_version_1_database_is_upgraded(tmp_path: Path, sample_tree: Path) -> None:
    """Sealed runs of an earlier version still verify after the upgrade."""
    from asgard.services.integrity_service import IntegrityService

    path = tmp_path / "old.db"
    with Database(path) as db:
        IntegrityService(db).create_baseline(sample_tree, "old")
        db.conn.executescript(
            "DROP TABLE monitors; DROP TABLE risk_results;"
            "DELETE FROM schema_meta WHERE version = 2;"
        )
    with Database(path) as db:
        assert db.schema_version() == 2
        assert verify_database(db).ok
        assert MonitorService(db).add(sample_tree) is not None
