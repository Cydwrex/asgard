"""Risk assessment from files to report."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from asgard.core.enums import ReportFormat
from asgard.core.errors import IntegrityViolationError
from asgard.modules.yara_scan import availability
from asgard.services.integrity_service import IntegrityService
from asgard.services.report_service import ReportService
from asgard.services.risk_service import RiskService
from asgard.storage.database import Database
from asgard.storage.repositories import RiskRepository
from asgard.storage.verify import verify_database

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
ROOT_PEM = (FIXTURES / "pe" / "test_root.pem").read_bytes()


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    root = tmp_path / "files"
    root.mkdir()
    for name in ("app_v1.exe", "app_v2_signed.exe"):
        shutil.copy(FIXTURES / "pe" / name, root / name)
    (root / "notes.txt").write_text("hello")
    (root / "gone.txt").write_text("x")
    return root


def test_all_checks_together(folder: Path, tmp_path: Path, db: Database) -> None:
    if not availability()[0]:
        pytest.skip(availability()[1])
    baseline = IntegrityService(db).create_baseline(folder, "before").run.run_id
    tampered = bytearray((folder / "app_v2_signed.exe").read_bytes())
    tampered[tampered.find(b"version two")] ^= 0x20
    (folder / "app_v2_signed.exe").write_bytes(tampered)
    shutil.copy(FIXTURES / "pe" / "lib.dll", folder / "holiday.jpg")  # a hidden program
    (folder / "notes.txt").write_text("ASGARD-TEST-MARKER")
    (folder / "gone.txt").unlink()

    rules = tmp_path / "rules.yar"
    rules.write_text('rule Marker { strings: $a = "ASGARD-TEST-MARKER" condition: $a }')

    outcome = RiskService(db, trusted_roots=[ROOT_PEM]).assess(
        folder, rules_path=rules, baseline_run_id=baseline
    )
    levels = {i.rel_path: i.assessment.level.value for i in outcome.items}
    assert levels["app_v2_signed.exe"] == "high"  # changed after signing
    assert levels["holiday.jpg"] == "medium"  # new and unsigned program
    assert levels["app_v1.exe"] == "low"  # unsigned, but known and unchanged
    assert levels["notes.txt"] == "medium"  # a rule matched
    assert outcome.deleted == ["gone.txt"]
    assert sum(outcome.run.summary["levels"].values()) == len(levels)
    assert verify_database(db).ok
    stored = {
        r.rel_path: r.level.value for r in RiskRepository(db).list_for_run(outcome.run.run_id)
    }
    assert stored == levels

    files = ReportService(db).export(outcome.run.run_id, list(ReportFormat), tmp_path / "out")
    data = json.loads(next(Path(f.path) for f in files if f.path.endswith(".json")).read_text())
    text = json.dumps(data)
    assert "changed after it was signed" in text and "YARA matches" in text
    assert "gone.txt" in text


def test_without_options_only_programs_get_a_level(folder: Path, db: Database) -> None:
    outcome = RiskService(db, trusted_roots=[ROOT_PEM]).assess(folder)
    levels = {i.rel_path: i.assessment.level.value for i in outcome.items}
    assert levels == {
        "app_v1.exe": "low",
        "app_v2_signed.exe": "low",
        "gone.txt": "unknown",
        "notes.txt": "unknown",
    }


def test_risk_rows_are_protected(folder: Path, db: Database) -> None:
    run_id = RiskService(db).assess(folder).run.run_id
    db.conn.execute("DROP TRIGGER risk_results_sealed_update")
    db.conn.execute("UPDATE risk_results SET level = 'low'")
    assert not verify_database(db).ok
    with pytest.raises(IntegrityViolationError):
        ReportService(db).build(run_id)


def test_missing_target_creates_no_run(tmp_path: Path, db: Database) -> None:
    with pytest.raises(ValueError, match="does not exist"):
        RiskService(db).assess(tmp_path / "nope")
    assert db.conn.execute("SELECT COUNT(*) FROM analysis_runs").fetchone()[0] == 0
