"""YARA runs: storage, sealing, reports, and behaviour without yara-python."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from asgard.core.enums import ReportFormat, RunType
from asgard.core.errors import OptionalDependencyMissingError
from asgard.modules.yara_scan import RuleCompileError, availability
from asgard.services import yara_service
from asgard.services.report_service import ReportService
from asgard.services.yara_service import YaraService
from asgard.storage.audit import AuditLog
from asgard.storage.database import Database
from asgard.storage.repositories import RunRepository, YaraRepository
from asgard.storage.verify import verify_database

RULES = Path(__file__).resolve().parent.parent / "fixtures" / "yara"
PE = Path(__file__).resolve().parent.parent / "fixtures" / "pe"
needs_yara = pytest.mark.skipif(not availability()[0], reason=availability()[1])


@pytest.fixture
def target(tmp_path: Path) -> Path:
    root = tmp_path / "target"
    (root / "sub").mkdir(parents=True)
    (root / "notes.txt").write_text("contains ASGARD-TEST-MARKER here")
    (root / "clean.txt").write_text("nothing")
    shutil.copy(PE / "app_v2.exe", root / "sub" / "app.exe")
    return root


@needs_yara
def test_scan_is_stored_sealed_and_reported(target: Path, db: Database, tmp_path: Path) -> None:
    outcome = YaraService(db).scan(target, RULES)
    s = outcome.run.summary
    assert (s["scanned"], s["matched_files"], s["matches"], s["errors"]) == (3, 2, 3, 0)
    assert s["rule_hits"] == {
        "extra.yara:Asgard_Test_Greeting": 1,
        "lab.yar:Asgard_Test_Marker": 1,
        "lab.yar:Asgard_Test_PE": 1,
    }
    rows = YaraRepository(db).list_for_run(outcome.run.run_id)
    assert {(r.rel_path, r.rule_name) for r in rows} == {
        ("notes.txt", "Asgard_Test_Marker"),
        ("sub/app.exe", "Asgard_Test_PE"),
        ("sub/app.exe", "Asgard_Test_Greeting"),
    }
    assert {r.ruleset_sha256 for r in rows} == {outcome.rules.sha256}
    run = RunRepository(db, AuditLog(db)).get(outcome.run.run_id)
    assert run is not None and run.run_type is RunType.YARA
    assert run.parameters["ruleset_sha256"] == outcome.rules.sha256
    assert [f["namespace"] for f in run.parameters["rule_files"]] == ["extra.yara", "lab.yar"]
    assert verify_database(db).ok

    report = ReportService(db).build(outcome.run.run_id)
    titles = [t.title for t in report.extra_tables]
    assert titles == ["YARA matches", "YARA rule files"]
    exported = ReportService(db).export(outcome.run.run_id, [ReportFormat.JSON], tmp_path / "out")
    data = json.loads(Path(exported[0].path).read_text(encoding="utf-8"))
    matches = next(t for t in data["extra_tables"] if t["title"] == "YARA matches")
    assert len(matches["rows"]) == 3


@needs_yara
def test_tampered_match_row_is_detected(target: Path, db: Database) -> None:
    outcome = YaraService(db).scan(target, RULES)
    with pytest.raises(Exception, match="sealed"):
        db.conn.execute("UPDATE yara_matches SET rule_name = 'x'")
    assert verify_database(db).ok
    assert outcome.run.run_id


@needs_yara
def test_bad_rules_create_no_run(target: Path, db: Database, tmp_path: Path) -> None:
    bad = tmp_path / "bad.yar"
    bad.write_text("rule { }")
    with pytest.raises(RuleCompileError):
        YaraService(db).scan(target, bad)
    with pytest.raises(ValueError, match="does not exist"):
        YaraService(db).scan(tmp_path / "missing", RULES)
    assert RunRepository(db, AuditLog(db)).list_recent() == []


def test_without_yara_python_nothing_is_faked(
    target: Path, db: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(yara_service, "availability", lambda: (False, "not installed"))
    with pytest.raises(OptionalDependencyMissingError, match="yara-python"):
        YaraService(db).scan(target, RULES)
    assert RunRepository(db, AuditLog(db)).list_recent() == []
