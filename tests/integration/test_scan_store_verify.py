"""End to end: scan a real tree, store it, seal it, verify it, reload it."""

from __future__ import annotations

from pathlib import Path

from asgard.core.enums import RunStatus, RunType
from asgard.core.session import AnalysisSession
from asgard.core.walker import TreeScanner
from asgard.platform import get_platform_adapter
from asgard.storage.audit import AuditLog
from asgard.storage.database import Database
from asgard.storage.repositories import FileRecordRepository, RunRepository
from asgard.storage.verify import verify_database


def test_baseline_roundtrip(sample_tree: Path, tmp_path: Path) -> None:
    db_path = tmp_path / "lab.db"
    session = AnalysisSession()
    scanner = TreeScanner(get_platform_adapter())

    with Database(db_path) as db:
        audit = AuditLog(db)
        runs = RunRepository(db, audit)
        files = FileRecordRepository(db, audit)
        run_id = runs.create(
            session, RunType.BASELINE, str(sample_tree), scanner.options.algorithms,
            {"symlink_policy": scanner.options.symlink_policy.value},
        )  # fmt: skip
        scanned = list(scanner.scan(sample_tree))
        assert files.add_many(run_id, scanned, batch_size=3) == len(scanned)
        summary = scanner.summary
        status = RunStatus.COMPLETED if summary.errors == 0 else RunStatus.COMPLETED_WITH_ERRORS
        runs.finish(run_id, status, {"files": summary.files, "errors": summary.errors})
        digest = runs.seal(run_id)
        head = audit.head()

    # Reopen from disk as a later session would.
    with Database(db_path) as db:
        report = verify_database(db, expected_head=head)
        assert report.ok, report.findings
        run = RunRepository(db, AuditLog(db)).get(run_id)
        assert run is not None and run.result_digest == digest
        stored = FileRecordRepository(db, AuditLog(db)).list_for_run(run_id)
        assert sorted(r.rel_path for r in stored) == sorted(r.rel_path for r in scanned)
        by_path = {r.rel_path: r for r in stored}
        for original in scanned:
            assert by_path[original.rel_path].hashes == original.hashes
            assert by_path[original.rel_path].read_status is original.read_status
