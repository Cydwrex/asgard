"""Reports: content, formats, recorded hashes and tamper detection."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from asgard.core.enums import ReportFormat, RunType
from asgard.core.errors import IntegrityViolationError
from asgard.reporting import DISCLAIMER, Report, Table, write_pdf
from asgard.reporting.pdf_exporter import MAX_PDF_ROWS, FontSet, find_fonts
from asgard.services.evidence_service import EvidenceService
from asgard.services.integrity_service import IntegrityService
from asgard.services.metadata_service import MetadataService
from asgard.services.report_service import ReportService, file_sha256
from asgard.storage.audit import AuditEvent, AuditLog
from asgard.storage.database import Database
from asgard.storage.verify import verify_database

pypdf = pytest.importorskip("pypdf")


def _pdf_text(path: str) -> str:
    return "\n".join(page.extract_text() for page in pypdf.PdfReader(path).pages)


def _compare_run(tree: Path, db: Database) -> str:
    svc = IntegrityService(db)
    base = svc.create_baseline(tree, "b1")
    (tree / "a.txt").write_bytes(b"alpha, edited")
    (tree / "new.txt").write_bytes(b"new")
    return svc.compare_with_baseline(base.run.run_id).run.run_id


def test_compare_report_in_all_formats(sample_tree: Path, db: Database, tmp_path: Path) -> None:
    run_id = _compare_run(sample_tree, db)
    service = ReportService(db)
    out = tmp_path / "reports"
    written = service.export(run_id, list(ReportFormat), out)
    assert [w.format for w in written] == [ReportFormat.PDF, ReportFormat.JSON, ReportFormat.CSV]
    for w in written:
        assert Path(w.path).parent == out and file_sha256(w.path) == w.sha256
        assert not Path(w.path + ".partial").exists()

    data = json.loads(Path(written[1].path).read_text(encoding="utf-8"))
    assert data["run"]["run_id"] == run_id
    assert data["report"]["disclaimer"] == DISCLAIMER
    rows = {r["path"]: r for r in data["findings"]["rows"]}
    assert rows["a.txt"]["result"] == "modified" and rows["new.txt"]["result"] == "added"
    assert rows["a.txt"]["old_sha256"] != rows["a.txt"]["new_sha256"]
    assert data["findings"]["rows"][0]["result"] != "unchanged"  # severity order
    events = [r["event"] for r in data["timeline"]["rows"]]
    assert events[0] == AuditEvent.RUN_STARTED and AuditEvent.RUN_SEALED in events
    # The chain head printed in the report is the head at generation time.
    assert data["chain_head"]["seq"] < AuditLog(db).head().seq

    with open(written[2].path, encoding="utf-8-sig", newline="") as fh:
        table = list(csv.reader(fh))
    assert table[0][:3] == ["run_id", "Path", "Result"]
    assert all(row[0] == run_id for row in table[1:])

    text = _pdf_text(written[0].path)
    assert "File Integrity Comparison" in text and run_id[:8] in text
    assert "technical observations" in text

    # Every export is recorded and audited with the file hash.
    recorded = service.list_reports(run_id)
    assert {r.file_sha256 for r in recorded} == {w.sha256 for w in written}
    exported = [e for e in AuditLog(db).entries(run_id) if e.event_type == "REPORT_EXPORTED"]
    assert len(exported) == 3
    assert verify_database(db).ok


def test_existing_files_are_never_overwritten(sample_tree: Path, db: Database,
                                              tmp_path: Path) -> None:  # fmt: skip
    run_id = IntegrityService(db).create_baseline(sample_tree, "b").run.run_id
    service = ReportService(db)
    first = service.export(run_id, [ReportFormat.JSON], tmp_path)[0]
    Path(first.path).write_text("keep", encoding="utf-8")
    # Same second, same stem: the second export must pick another name.
    again = service.export(run_id, [ReportFormat.JSON], tmp_path)[0]
    assert Path(first.path).read_text(encoding="utf-8") == "keep"
    assert again.path != first.path


def test_verify_file_detects_edits_and_missing_files(sample_tree: Path, db: Database,
                                                     tmp_path: Path) -> None:  # fmt: skip
    run_id = IntegrityService(db).create_baseline(sample_tree, "b").run.run_id
    service = ReportService(db)
    exported = service.export(run_id, [ReportFormat.JSON, ReportFormat.CSV], tmp_path)
    assert service.verify_file(exported[0].report_id).ok
    Path(exported[0].path).write_text("{}", encoding="utf-8")
    edited = service.verify_file(exported[0].report_id)
    assert not edited.ok and "differs" in edited.reason
    Path(exported[1].path).unlink()
    missing = service.verify_file(exported[1].report_id)
    assert not missing.ok and missing.actual_sha256 is None


def test_evidence_and_metadata_reports(sample_tree: Path, db: Database, tmp_path: Path) -> None:
    evidence = EvidenceService(db).acquire([sample_tree / "a.txt"], case_label="K-1")
    meta = MetadataService(db).analyze(sample_tree)
    service = ReportService(db)
    ev = service.build(evidence.run.run_id)
    assert ev.findings.title == "Evidence items"
    assert ev.findings.rows[0]["status"] == "verified"
    assert ev.findings.rows[0]["pre_sha256"] == ev.findings.rows[0]["post_sha256"]
    md = service.build(meta.run.run_id)
    assert {r["path"] for r in md.findings.rows} >= {"a.txt", "sub/deeper/d.txt"}
    assert md.run["run_type"] == RunType.METADATA.value
    pdf = service.export(evidence.run.run_id, [ReportFormat.PDF], tmp_path)[0]
    assert "Evidence Integrity" in _pdf_text(pdf.path)


def test_tampered_run_is_not_reported(sample_tree: Path, db: Database, tmp_path: Path) -> None:
    run_id = IntegrityService(db).create_baseline(sample_tree, "b").run.run_id
    names = [r[0] for r in db.conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'")]
    for name in names:
        db.conn.execute(f"DROP TRIGGER {name}")
    db.conn.execute("UPDATE file_records SET size = 1 WHERE rel_path = 'a.txt'")
    with pytest.raises(IntegrityViolationError):
        ReportService(db).export(run_id, [ReportFormat.JSON], tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_verifier_flags_report_rows_without_matching_audit(sample_tree: Path, db: Database,
                                                           tmp_path: Path) -> None:  # fmt: skip
    run_id = IntegrityService(db).create_baseline(sample_tree, "b").run.run_id
    ReportService(db).export(run_id, [ReportFormat.JSON], tmp_path)
    db.conn.execute("DROP TRIGGER reports_no_update")
    db.conn.execute("UPDATE reports SET file_sha256 = 'forged'")
    report = verify_database(db)
    assert not report.ok
    assert any(f.kind == "report_event" for f in report.findings)


def test_pdf_handles_unicode_and_large_tables(tmp_path: Path) -> None:
    rows = [{"path": f"dosya_ğüşıöç_{i}.txt", "status": "ok"} for i in range(MAX_PDF_ROWS + 10)]
    report = Report(
        title="Test", generated_at="2026-01-01T00:00:00Z", generated_by="tester",
        app_version="0", run={"run_id": "r1"}, environment={}, parameters={}, summary={},
        findings=Table("Files", [("path", "Path"), ("status", "Status")], rows,
                       mono=frozenset({"path"})),
        timeline=Table("Audit timeline", [("seq", "Seq")], []),
        chain_head={"seq": 1, "entry_hash": "0" * 64}, notes=["note"],
    )  # fmt: skip
    fonts = find_fonts()
    out = tmp_path / "big.pdf"
    write_pdf(report, out, fonts=fonts)
    text = _pdf_text(str(out))
    assert f"first {MAX_PDF_ROWS} of {MAX_PDF_ROWS + 10} rows" in text
    if fonts.unicode:
        assert "dosya_ğüşıöç_0.txt" in text
    # Without a Unicode font the PDF says that characters were replaced.
    fallback = tmp_path / "fallback.pdf"
    write_pdf(report, fallback, fonts=FontSet("Helvetica", "Helvetica-Bold", "Courier", False))
    assert "No Unicode font" in _pdf_text(str(fallback))
