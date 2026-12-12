"""End to end: baseline -> change the tree -> compare, through the service layer."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from asgard.core.enums import ChangeType, HashAlgorithm, RunStatus, RunType
from asgard.core.errors import IntegrityViolationError, RunFailedError
from asgard.core.progress import CancellationToken, ProgressEvent
from asgard.core.walker import ScanOptions
from asgard.services.integrity_service import IntegrityService
from asgard.services.metadata_service import MetadataService
from asgard.storage.audit import AuditLog
from asgard.storage.database import Database
from asgard.storage.repositories import ChangeItemRepository, RunRepository
from asgard.storage.verify import verify_database


def _drop_triggers(db: Database) -> None:
    names = [r[0] for r in db.conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'")]
    for name in names:
        db.conn.execute(f"DROP TRIGGER {name}")


def test_baseline_then_compare_detects_every_category(sample_tree: Path, db: Database) -> None:
    service = IntegrityService(db)
    baseline = service.create_baseline(sample_tree, "lab-1")
    assert baseline.run.status is RunStatus.COMPLETED
    assert baseline.baseline_id is not None
    assert service.list_baselines()[0].name == "lab-1"

    # Modify the tree: content edit, new file, deletion, metadata-only change.
    (sample_tree / "a.txt").write_bytes(b"alpha, edited")
    (sample_tree / "new.txt").write_bytes(b"new file")
    (sample_tree / "sub" / "c.txt").unlink()
    st = os.stat(sample_tree / "empty.txt")
    os.utime(sample_tree / "empty.txt", ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))

    outcome = service.compare_with_baseline(baseline.run.run_id)
    assert outcome.run.status is RunStatus.COMPLETED
    assert outcome.comparison is not None
    by_path = {i.rel_path: i.change_type for i in outcome.comparison.items}
    assert by_path["a.txt"] is ChangeType.MODIFIED
    assert by_path["new.txt"] is ChangeType.ADDED
    assert by_path["sub/c.txt"] is ChangeType.DELETED
    assert by_path["empty.txt"] is ChangeType.METADATA_CHANGED
    assert by_path["b.bin"] is ChangeType.UNCHANGED
    # Writing into sub/ changes the directory's mtime too.
    assert by_path["sub"] is ChangeType.METADATA_CHANGED

    stored = ChangeItemRepository(db).list_for_run(outcome.run.run_id)
    assert len(stored) == len(outcome.comparison.items)
    modified = next(s for s in stored if s.rel_path == "a.txt")
    assert modified.old_record_id is not None and modified.new_record_id is not None
    assert {c["field"] for c in modified.details["changes"]} >= {"content_sha256", "size"}

    run = RunRepository(db, AuditLog(db)).get(outcome.run.run_id)
    assert run is not None and run.sealed and run.run_type is RunType.INTEGRITY_COMPARE
    assert run.summary is not None and run.summary["changes"]["added"] == 1
    assert verify_database(db).ok


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="POSIX permissions")
def test_permission_change_is_metadata_changed(sample_tree: Path, db: Database) -> None:
    service = IntegrityService(db)
    baseline = service.create_baseline(sample_tree, "perm")
    os.chmod(sample_tree / "a.txt", 0o600)
    outcome = service.compare_with_baseline(baseline.run.run_id)
    assert outcome.comparison is not None
    item = next(i for i in outcome.comparison.items if i.rel_path == "a.txt")
    assert item.change_type is ChangeType.METADATA_CHANGED
    assert item.changed_field_names == ("mode",)


def test_compare_reuses_baseline_algorithms(sample_tree: Path, db: Database) -> None:
    baseline = IntegrityService(
        db, scan_options=ScanOptions(algorithms=(HashAlgorithm.SHA256,))
    ).create_baseline(sample_tree, "sha256-only")
    outcome = IntegrityService(db).compare_with_baseline(baseline.run.run_id)
    assert outcome.counts[ChangeType.ERROR] == 0
    assert outcome.counts[ChangeType.UNCHANGED] == 7


def test_compare_against_other_root(sample_tree: Path, tmp_path: Path, db: Database) -> None:
    service = IntegrityService(db)
    baseline = service.create_baseline(sample_tree, "orig")
    copy = tmp_path / "copy"
    copy.mkdir()
    (copy / "a.txt").write_bytes(b"alpha")
    outcome = service.compare_with_baseline(baseline.run.run_id, copy)
    assert outcome.counts[ChangeType.DELETED] == 6  # everything except a.txt is missing
    assert outcome.comparison is not None
    a = next(i for i in outcome.comparison.items if i.rel_path == "a.txt")
    assert a.change_type in (ChangeType.UNCHANGED, ChangeType.METADATA_CHANGED)


def test_tampered_baseline_is_refused(sample_tree: Path, db: Database) -> None:
    service = IntegrityService(db)
    baseline = service.create_baseline(sample_tree, "lab")
    _drop_triggers(db)
    db.conn.execute(
        "UPDATE file_records SET sha256 = ? WHERE run_id = ? AND rel_path = 'a.txt'",
        ("0" * 64, baseline.run.run_id),
    )
    with pytest.raises(IntegrityViolationError, match="integrity check"):
        service.compare_with_baseline(baseline.run.run_id)


def test_cancelled_baseline_is_sealed_and_unusable(sample_tree: Path, db: Database) -> None:
    token = CancellationToken()

    def cancel_after_two(event: ProgressEvent) -> None:
        if event.entries_done == 2:
            token.cancel()

    service = IntegrityService(db)
    outcome = service.create_baseline(sample_tree, "half", cancel=token, progress=cancel_after_two)
    assert outcome.run.status is RunStatus.CANCELLED
    assert outcome.baseline_id is None
    assert outcome.run.summary["cancelled"] is True
    run = RunRepository(db, AuditLog(db)).get(outcome.run.run_id)
    assert run is not None and run.sealed
    with pytest.raises(IntegrityViolationError, match="not a baseline"):
        service.compare_with_baseline(outcome.run.run_id)


def test_missing_root_fails_cleanly(tmp_path: Path, db: Database) -> None:
    with pytest.raises(RunFailedError) as info:
        IntegrityService(db).create_baseline(tmp_path / "missing", "x")
    run = RunRepository(db, AuditLog(db)).get(info.value.run_id)
    assert run is not None and run.status is RunStatus.FAILED and run.sealed
    assert run.summary is not None and "[VANISHED]" in run.summary["error"]


def test_metadata_service(sample_tree: Path, db: Database) -> None:
    outcome = MetadataService(db).analyze(sample_tree / "b.bin")
    assert outcome.run.status is RunStatus.COMPLETED
    assert len(outcome.reports) == 1
    assert outcome.reports[0].size == 4096
    assert verify_database(db).ok
