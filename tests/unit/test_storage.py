"""Database schema, audit chain, sealed runs and integrity verification."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from asgard.core.enums import (
    EntryType,
    HashAlgorithm,
    ReadStatus,
    RunStatus,
    RunType,
)
from asgard.core.errors import IntegrityViolationError
from asgard.core.models import FileMetadata, FileRecord
from asgard.core.session import AnalysisSession
from asgard.storage.audit import AuditLog, ChainHead, compute_entry_hash
from asgard.storage.database import Database
from asgard.storage.repositories import FileRecordRepository, RunRepository
from asgard.storage.rowhash import HASHED_COLUMNS, compute_row_hash
from asgard.storage.verify import verify_database

ALGOS = (HashAlgorithm.SHA256, HashAlgorithm.SHA512)


def _record(path: str, status: ReadStatus = ReadStatus.OK) -> FileRecord:
    meta = FileMetadata(
        size=3, mtime_ns=10, atime_ns=11, ctime_ns=12, birthtime_ns=None, mode=0o644,
        uid=1000, gid=1000, owner="u", group="g", readonly=False,
        unsupported=("birthtime_ns",),
    )  # fmt: skip
    hashes = {HashAlgorithm.SHA256: "a" * 64, HashAlgorithm.SHA512: "b" * 128}
    if status is ReadStatus.OK:
        return FileRecord(path, EntryType.FILE, status, meta, hashes)
    return FileRecord(path, EntryType.FILE, status, meta, error_code="PERMISSION_DENIED",
                      error_message="Permission denied")  # fmt: skip


def _sealed_run(db: Database, audit: AuditLog, session: AnalysisSession) -> str:
    runs = RunRepository(db, audit)
    run_id = runs.create(session, RunType.BASELINE, "/data", ALGOS)
    FileRecordRepository(db, audit).add_many(
        run_id, [_record("a.txt"), _record("b.txt", ReadStatus.ERROR)]
    )
    runs.finish(run_id, RunStatus.COMPLETED_WITH_ERRORS, {"files": 1, "errors": 1})
    runs.seal(run_id)
    return run_id


def _tamper(db: Database, sql: str, params: tuple[object, ...] = ()) -> None:
    """Simulate an attacker with write access: drop all triggers, then run ``sql``."""
    names = [r[0] for r in db.conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'")]
    for name in names:
        db.conn.execute(f"DROP TRIGGER {name}")
    db.conn.execute(sql, params)


# ------------------------------------------------------------------ schema


def test_migration_is_applied_once(tmp_path: Path) -> None:
    path = tmp_path / "x.db"
    with Database(path) as first:
        assert first.schema_version() == 1
    with Database(path) as second:  # reopening must not re-run DDL
        assert second.schema_version() == 1
        assert second.integrity_check() == ["ok"]


def test_hashed_columns_match_schema(db: Database) -> None:
    for table, columns in HASHED_COLUMNS.items():
        actual = [r["name"] for r in db.conn.execute(f"PRAGMA table_info({table})")]
        assert set(actual) - {"id", "row_hash"} == set(columns), table


def test_foreign_keys_enforced(db: Database) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        db.conn.execute(
            "INSERT INTO reports (run_id, format, file_path, file_sha256, generated_at, audit_seq)"
            " VALUES ('missing', 'pdf', 'x', 'y', 'z', 1)"
        )


# -------------------------------------------------------------- audit chain


def test_chain_links_and_verifies(audit: AuditLog) -> None:
    first = audit.append("A", {"n": 1})
    second = audit.append("B", {"n": 2, "text": "Çağrı"})
    assert first.prev_hash == "0" * 64
    assert second.prev_hash == first.entry_hash
    assert second.entry_hash == compute_entry_hash(
        first.entry_hash, 2, second.ts_utc, None, second.actor, "B", {"n": 2, "text": "Çağrı"}
    )
    result = audit.verify()
    assert result.ok and result.entries_checked == 2
    assert result.head == ChainHead(2, second.entry_hash)


def test_triggers_block_audit_changes(db: Database, audit: AuditLog) -> None:
    audit.append("A")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        db.conn.execute("UPDATE audit_log SET event_type = 'X'")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        db.conn.execute("DELETE FROM audit_log")


def test_edited_entry_breaks_chain(db: Database, audit: AuditLog) -> None:
    for i in range(5):
        audit.append("E", {"i": i})
    _tamper(db, "UPDATE audit_log SET payload_json = '{\"i\":99}' WHERE seq = 3")
    result = audit.verify()
    assert not result.ok
    assert result.first_broken_seq == 3
    assert result.reason == "entry_hash does not match its content"


def test_deleted_middle_entry_is_detected(db: Database, audit: AuditLog) -> None:
    for i in range(4):
        audit.append("E", {"i": i})
    _tamper(db, "DELETE FROM audit_log WHERE seq = 2")
    result = audit.verify()
    assert not result.ok and result.first_broken_seq == 3
    assert "sequence gap" in (result.reason or "")


def test_truncation_needs_saved_head(db: Database, audit: AuditLog) -> None:
    for i in range(4):
        audit.append("E", {"i": i})
    saved = audit.head()
    _tamper(db, "DELETE FROM audit_log WHERE seq = 4")
    assert audit.verify().ok  # the remaining chain is internally consistent ...
    result = audit.verify(expected_head=saved)  # ... but the saved head exposes it
    assert not result.ok and "shorter" in (result.reason or "")


def test_rewritten_chain_is_detected_by_saved_head(db: Database, audit: AuditLog) -> None:
    for i in range(3):
        audit.append("E", {"i": i})
    saved = audit.head()
    _tamper(db, "DELETE FROM audit_log")
    forged = AuditLog(db)
    for i in range(3):
        forged.append("E", {"i": i * 10})  # a perfectly valid, but different, chain
    assert forged.verify().ok
    result = forged.verify(expected_head=saved)
    assert not result.ok and "rewritten" in (result.reason or "")


def test_non_canonical_payload_is_detected(db: Database, audit: AuditLog) -> None:
    audit.append("E", {"a": 1, "b": 2})
    _tamper(db, 'UPDATE audit_log SET payload_json = \'{"b":2, "a":1}\'')
    assert "canonical" in (audit.verify().reason or "")


# ------------------------------------------------------------------- runs


def test_run_lifecycle_and_roundtrip(
    db: Database, audit: AuditLog, session: AnalysisSession
) -> None:
    run_id = _sealed_run(db, audit, session)
    run = RunRepository(db, audit).get(run_id)
    assert run is not None and run.sealed
    assert run.status is RunStatus.COMPLETED_WITH_ERRORS
    assert run.hash_algorithms == ALGOS
    records = FileRecordRepository(db, audit).list_for_run(run_id)
    assert records[0] == _record("a.txt")
    assert records[1].read_status is ReadStatus.ERROR
    events = [e.event_type for e in audit.entries(run_id)]
    assert events == ["RUN_STARTED", "FILE_ERROR", "RUN_FINISHED", "RUN_SEALED"]


def test_sealed_run_cannot_change(db: Database, audit: AuditLog, session: AnalysisSession) -> None:
    run_id = _sealed_run(db, audit, session)
    for sql in (
        "UPDATE file_records SET sha256 = 'x'",
        "DELETE FROM file_records",
        "UPDATE analysis_runs SET status = 'failed'",
        "DELETE FROM analysis_runs",
    ):
        with pytest.raises(sqlite3.IntegrityError, match="sealed"):
            db.conn.execute(sql)
    with pytest.raises(sqlite3.IntegrityError, match="sealed"):
        FileRecordRepository(db, audit).add_many(run_id, [_record("late.txt")])


def test_seal_rules(db: Database, audit: AuditLog, session: AnalysisSession) -> None:
    runs = RunRepository(db, audit)
    run_id = runs.create(session, RunType.BASELINE, "/data", ALGOS)
    with pytest.raises(IntegrityViolationError, match="finished"):
        runs.seal(run_id)
    runs.finish(run_id, RunStatus.COMPLETED)
    with pytest.raises(IntegrityViolationError):
        runs.finish(run_id, RunStatus.COMPLETED)
    runs.seal(run_id)
    with pytest.raises(IntegrityViolationError, match="already sealed"):
        runs.seal(run_id)


def test_failed_transaction_leaves_no_partial_run(
    db: Database, audit: AuditLog, session: AnalysisSession
) -> None:
    runs = RunRepository(db, audit)
    runs.create(session, RunType.BASELINE, "/data", ALGOS)
    with pytest.raises(sqlite3.IntegrityError):  # same run id twice
        runs.create(session, RunType.BASELINE, "/data", ALGOS)
    assert len(audit.entries()) == 1  # the second RUN_STARTED was rolled back too


# ---------------------------------------------------------- verification


def test_clean_database_verifies(db: Database, audit: AuditLog, session: AnalysisSession) -> None:
    _sealed_run(db, audit, session)
    report = verify_database(db, record=True)
    assert report.ok
    assert report.sealed_runs_checked == 1 and report.rows_checked == 2
    assert audit.entries()[-1].event_type == "INTEGRITY_VERIFIED"


def test_edited_row_is_found(db: Database, audit: AuditLog, session: AnalysisSession) -> None:
    _sealed_run(db, audit, session)
    _tamper(db, "UPDATE file_records SET sha256 = ? WHERE rel_path = 'a.txt'", ("c" * 64,))
    kinds = {f.kind for f in verify_database(db).findings}
    assert kinds == {"row_hash"}


def test_row_with_recomputed_hash_is_still_found(
    db: Database, audit: AuditLog, session: AnalysisSession
) -> None:
    _sealed_run(db, audit, session)
    _tamper(db, "UPDATE file_records SET sha256 = ? WHERE rel_path = 'a.txt'", ("c" * 64,))
    row = db.conn.execute("SELECT * FROM file_records WHERE rel_path = 'a.txt'").fetchone()
    db.conn.execute(
        "UPDATE file_records SET row_hash = ? WHERE id = ?",
        (compute_row_hash("file_records", row), row["id"]),
    )
    report = verify_database(db)
    assert not report.ok
    assert {f.kind for f in report.findings} == {"result_digest"}


def test_forged_digest_is_caught_by_audit_entry(
    db: Database, audit: AuditLog, session: AnalysisSession
) -> None:
    run_id = _sealed_run(db, audit, session)
    _tamper(db, "DELETE FROM file_records WHERE rel_path = 'b.txt'")
    from asgard.storage.repositories import compute_result_digest

    digest, _ = compute_result_digest(db.conn, run_id)
    db.conn.execute("UPDATE analysis_runs SET result_digest = ? WHERE id = ?", (digest, run_id))
    report = verify_database(db)
    assert {f.kind for f in report.findings} == {"seal_event"}
