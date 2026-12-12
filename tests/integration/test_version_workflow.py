"""Version comparison through the service layer, with stored PE details."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest

from asgard.core.enums import ChangeType, ReportFormat, RunStatus, RunType
from asgard.core.progress import CancellationToken
from asgard.services.metadata_service import MetadataService
from asgard.services.report_service import ReportService
from asgard.services.version_service import VersionCompareService
from asgard.storage.audit import AuditLog
from asgard.storage.database import Database
from asgard.storage.repositories import (
    ChangeItemRepository,
    PeInfoRepository,
    RunRepository,
    SignatureRepository,
    VersionComparisonRepository,
)
from asgard.storage.verify import verify_database

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "pe"


@pytest.fixture
def versions(tmp_path: Path) -> tuple[Path, Path]:
    old, new = tmp_path / "v1", tmp_path / "v2"
    (old / "bin").mkdir(parents=True)
    (new / "bin").mkdir(parents=True)
    shutil.copy(FIXTURES / "app_v1.exe", old / "bin" / "app.exe")
    shutil.copy(FIXTURES / "app_v2.exe", new / "bin" / "app.exe")
    shutil.copy(FIXTURES / "lib.dll", old / "bin" / "lib.dll")
    shutil.copy(FIXTURES / "lib.dll", new / "bin" / "lib.dll")
    (old / "readme.txt").write_text("1.0")
    (new / "readme.txt").write_text("1.1")
    (new / "changelog.txt").write_text("new")
    return old, new


def test_compare_versions_stores_both_snapshots(versions: tuple[Path, Path],
                                                db: Database) -> None:  # fmt: skip
    old, new = versions
    outcome = VersionCompareService(db).compare(old, new, old_label="1.0", new_label="1.1")
    assert outcome.old_run.status is RunStatus.COMPLETED
    assert outcome.run is not None and outcome.run.status is RunStatus.COMPLETED
    runs = RunRepository(db, AuditLog(db))
    old_run, new_run = runs.get(outcome.old_run.run_id), runs.get(outcome.run.run_id)
    assert old_run is not None and new_run is not None
    assert (
        old_run.run_type is RunType.VERSION_COMPARE
        and old_run.parameters["role"] == "old_snapshot"
    )
    assert new_run.parameters["old_snapshot_run_id"] == old_run.id

    changes = {c.rel_path: c for c in ChangeItemRepository(db).list_for_run(new_run.id)}
    assert changes["bin/app.exe"].change_type is ChangeType.MODIFIED
    assert changes["bin/lib.dll"].change_type is ChangeType.UNCHANGED  # content-only default
    assert changes["changelog.txt"].change_type is ChangeType.ADDED
    assert changes["bin/app.exe"].old_record_id is not None

    header = VersionComparisonRepository(db).get(new_run.id)
    assert header is not None and header.old_label == "1.0"
    fields = {c["field"] for c in header.summary["pe_diffs"]["bin/app.exe"]}
    assert "version.FileVersion" in fields
    assert set(PeInfoRepository(db).list_for_run(old_run.id)) == {"bin/app.exe", "bin/lib.dll"}
    assert PeInfoRepository(db).list_for_run(new_run.id)["bin/lib.dll"]["exports_count"] == 2
    assert verify_database(db).ok


def test_signature_checker_results_are_stored(versions: tuple[Path, Path], db: Database) -> None:
    calls: list[str] = []

    def checker(path: str) -> dict[str, Any]:
        calls.append(Path(path).name)
        status = "valid" if "v2" in path else "not_signed"
        return {"status": status, "method": "test"}

    old, new = versions
    outcome = VersionCompareService(db, signature_checker=checker).compare(old, new)
    assert sorted(calls) == ["app.exe", "app.exe", "lib.dll", "lib.dll"]
    assert outcome.run is not None
    rows = SignatureRepository(db).list_for_run(outcome.run.run_id)
    assert {r.rel_path: r.status for r in rows} == {"bin/app.exe": "valid", "bin/lib.dll": "valid"}
    header = VersionComparisonRepository(db).get(outcome.run.run_id)
    assert header is not None
    assert header.summary["signature_changes"]["bin/app.exe"] == {"old": "not_signed",
                                                                  "new": "valid"}  # fmt: skip


def test_same_location_and_missing_paths_are_rejected(versions: tuple[Path, Path],
                                                      db: Database) -> None:  # fmt: skip
    old, _ = versions
    service = VersionCompareService(db)
    with pytest.raises(ValueError):
        service.compare(old, old)
    with pytest.raises(ValueError):
        service.compare(old, old.parent / "missing")
    assert RunRepository(db, AuditLog(db)).list_recent() == []


def test_cancel_during_old_scan_records_only_that_run(versions: tuple[Path, Path],
                                                      db: Database) -> None:  # fmt: skip
    token = CancellationToken()
    token.cancel()
    outcome = VersionCompareService(db).compare(*versions, cancel=token)
    assert outcome.old_run.status is RunStatus.CANCELLED and outcome.run is None
    assert len(RunRepository(db, AuditLog(db)).list_recent()) == 1


def test_version_report_lists_pe_differences(versions: tuple[Path, Path], db: Database,
                                             tmp_path: Path) -> None:  # fmt: skip
    outcome = VersionCompareService(db).compare(*versions, old_label="1.0", new_label="1.1")
    assert outcome.run is not None
    service = ReportService(db)
    report = service.build(outcome.run.run_id)
    titles = [t.title for t in report.extra_tables]
    assert titles[0] == "PE differences (1.0 -> 1.1)" and "PE files" in titles
    assert any(r["field"] == "version.FileVersion" for r in report.extra_tables[0].rows)
    assert {r["path"] for r in report.findings.rows} >= {"bin/app.exe", "changelog.txt"}
    old_report = service.build(outcome.old_run.run_id)
    assert [t.title for t in old_report.extra_tables] == ["PE files"]
    written = service.export(outcome.run.run_id, [ReportFormat.PDF], tmp_path)
    assert Path(written[0].path).stat().st_size > 0


def test_metadata_analysis_reads_pe_version_info(versions: tuple[Path, Path],
                                                 db: Database) -> None:  # fmt: skip
    outcome = MetadataService(db).analyze(versions[1])
    reports = {r.rel_path: r for r in outcome.reports}
    assert reports["bin/app.exe"].version_info is not None
    assert reports["bin/app.exe"].version_info["FileVersion"] == "1.1.0.0"
    assert reports["readme.txt"].version_info is None
    stored = PeInfoRepository(db).list_for_run(outcome.run.run_id)
    assert set(stored) == {"bin/app.exe", "bin/lib.dll"}
