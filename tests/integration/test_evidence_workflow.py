"""Evidence acquisition and re-verification through the service layer."""

from __future__ import annotations

from pathlib import Path

import pytest

from asgard.core.enums import AccessMode, IntegrityStatus, RunStatus, RunType
from asgard.core.errors import IntegrityViolationError
from asgard.services.evidence_service import EvidenceService
from asgard.services.integrity_service import IntegrityService
from asgard.storage.audit import AuditEvent, AuditLog
from asgard.storage.database import Database
from asgard.storage.repositories import EvidenceRepository, RunRepository
from asgard.storage.verify import verify_database


def test_acquire_records_items_timeline_and_seal(sample_tree: Path, db: Database) -> None:
    outcome = EvidenceService(db).acquire([sample_tree / "a.txt", sample_tree / "sub"],
                                          case_label="CASE-7")  # fmt: skip
    assert outcome.run.status is RunStatus.COMPLETED
    assert outcome.run.summary["verified"] == 3
    rows = EvidenceRepository(db).list_for_run(outcome.run.run_id)
    assert [Path(r.source_path).name for r in rows] == ["a.txt", "c.txt", "d.txt"]
    assert all(r.integrity_status is IntegrityStatus.VERIFIED for r in rows)
    assert all(r.case_label == "CASE-7" and r.pre_hashes == r.post_hashes for r in rows)
    run = RunRepository(db, AuditLog(db)).get(outcome.run.run_id)
    assert run is not None and run.sealed and run.run_type is RunType.EVIDENCE
    events = [e.event_type for e in AuditLog(db).entries(outcome.run.run_id)]
    assert events.count(AuditEvent.EVIDENCE_RESULT) == 3
    assert events.count(AuditEvent.EVIDENCE_HASHED) == 6  # pre + post per file
    assert verify_database(db).ok


def test_verified_copy_mode_goes_into_run_folder(sample_tree: Path, db: Database,
                                                 tmp_path: Path) -> None:  # fmt: skip
    copies = tmp_path / "work"
    outcome = EvidenceService(db).acquire(
        [sample_tree / "b.bin"], mode=AccessMode.VERIFIED_COPY, copy_dir=copies
    )
    item = outcome.items[0]
    assert item.status is IntegrityStatus.VERIFIED
    assert item.copy is not None
    assert Path(item.copy.path).parent == copies / outcome.run.run_id
    events = [e.event_type for e in AuditLog(db).entries(outcome.run.run_id)]
    assert AuditEvent.EVIDENCE_COPIED in events


def test_copy_folder_inside_evidence_is_rejected(sample_tree: Path, db: Database) -> None:
    with pytest.raises(ValueError, match="inside"):
        EvidenceService(db).acquire(
            [sample_tree], mode=AccessMode.VERIFIED_COPY, copy_dir=sample_tree / "copies"
        )
    assert RunRepository(db, AuditLog(db)).list_recent() == []


def test_empty_selection_creates_no_run(tmp_path: Path, db: Database) -> None:
    (tmp_path / "empty").mkdir()
    with pytest.raises(ValueError):
        EvidenceService(db).acquire([tmp_path / "empty"])


def test_reverify_detects_changed_and_missing_evidence(sample_tree: Path, db: Database) -> None:
    service = EvidenceService(db)
    first = service.acquire([sample_tree / "a.txt", sample_tree / "b.bin",
                             sample_tree / "empty.txt"])  # fmt: skip
    (sample_tree / "a.txt").write_bytes(b"tampered")
    (sample_tree / "b.bin").unlink()

    again = service.reverify(first.run.run_id)
    by_name = {Path(i.source_path).name: i.status for i in again.items}
    assert by_name == {
        "a.txt": IntegrityStatus.MISMATCH,
        "b.bin": IntegrityStatus.INCOMPLETE,
        "empty.txt": IntegrityStatus.VERIFIED,
    }
    assert again.run.status is RunStatus.COMPLETED_WITH_ERRORS
    assert again.run.summary["reverifies_run_id"] == first.run.run_id
    rows = EvidenceRepository(db).list_for_run(again.run.run_id)
    original = EvidenceRepository(db).list_for_run(first.run.run_id)
    assert rows[0].pre_hashes == original[0].pre_hashes  # reference is the recorded hash
    assert verify_database(db).ok


def test_reverify_refuses_tampered_or_wrong_run(sample_tree: Path, db: Database) -> None:
    service = EvidenceService(db)
    baseline = IntegrityService(db).create_baseline(sample_tree, "b")
    with pytest.raises(ValueError):
        service.reverify(baseline.run.run_id)
    first = service.acquire([sample_tree / "a.txt"])
    names = [r[0] for r in db.conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'")]
    for name in names:
        db.conn.execute(f"DROP TRIGGER {name}")
    db.conn.execute("UPDATE evidence_items SET pre_sha256 = 'forged'")
    with pytest.raises(IntegrityViolationError):
        service.reverify(first.run.run_id)
