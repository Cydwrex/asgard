"""``asgard --self-check``: proves that an installation or a packaged build works.

Runs without a display and without touching the user's data: everything happens
in a temporary folder with a temporary database. Each check really runs the
code it names (hashing, baseline and comparison, sealing, integrity verification,
signature verifier, YARA, PDF/JSON/CSV export, the Qt GUI), so a missing library
or data file in a build shows up here instead of at the user's desk.
"""

from __future__ import annotations

import os
import platform
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

from asgard import APP_NAME, __version__


@dataclass(frozen=True, slots=True)
class CheckResult:
    """Outcome of one check. ``optional`` failures do not fail the self-check."""

    name: str
    ok: bool
    detail: str
    optional: bool = False


def run_self_check(out: TextIO | None = None, *, gui: bool = True) -> int:
    """Run every check, print one line per check and return the exit code (0 = passed)."""
    out = out or sys.stdout
    print(f"{APP_NAME} {__version__} self-check", file=out)
    print(f"Python {sys.version.split()[0]} on {platform.platform()}", file=out)
    results: list[CheckResult] = []
    with tempfile.TemporaryDirectory(prefix="asgard-selfcheck-") as tmp:
        work = Path(tmp)
        checks: list[tuple[str, Callable[[Path], str], bool]] = [
            ("hashing", _hashing, False),
            ("analysis, sealing and database integrity", _analysis, False),
            ("folder monitoring and risk levels", _monitoring_and_risk, False),
            ("signature verifier", _signatures, False),
            ("reports (PDF, JSON, CSV)", _reports, False),
            ("bundled fonts", _fonts, False),
            ("YARA (optional)", _yara, True),
        ]
        if gui:
            checks.append(("graphical interface (offscreen)", _gui, False))
        for name, check, optional in checks:
            started = time.perf_counter()
            try:
                detail = check(work)
                ok = True
            except _UnavailableError as exc:
                detail, ok = str(exc), False
            except Exception as exc:  # report every failure, keep checking
                detail, ok = f"{type(exc).__name__}: {exc}", False
            elapsed = time.perf_counter() - started
            results.append(CheckResult(name, ok, f"{detail} ({elapsed:.2f} s)", optional))
            mark = "OK  " if ok else ("SKIP" if optional else "FAIL")
            print(f"[{mark}] {name}: {results[-1].detail}", file=out)
    failed = [r for r in results if not r.ok and not r.optional]
    print("Self-check passed." if not failed else f"Self-check FAILED: {len(failed)}", file=out)
    return 0 if not failed else 1


class _UnavailableError(Exception):
    """An optional feature is not installed."""


def _hashing(_work: Path) -> str:
    import hashlib

    from asgard.core.enums import HashAlgorithm
    from asgard.core.hashing import hash_bytes

    data = b"asgard self-check"
    got = hash_bytes(data, (HashAlgorithm.SHA256, HashAlgorithm.SHA512))
    assert got[HashAlgorithm.SHA256] == hashlib.sha256(data).hexdigest()
    assert got[HashAlgorithm.SHA512] == hashlib.sha512(data).hexdigest()
    return "SHA-256 and SHA-512 match hashlib"


def _sample_tree(work: Path) -> Path:
    root = work / "sample"
    (root / "sub").mkdir(parents=True, exist_ok=True)
    (root / "a.txt").write_text("alpha", encoding="utf-8")
    (root / "sub" / "b.txt").write_text("bravo", encoding="utf-8")
    return root


def _analysis(work: Path) -> str:
    from asgard.services.integrity_service import IntegrityService
    from asgard.storage.database import Database
    from asgard.storage.verify import verify_database

    root = _sample_tree(work)
    with Database(work / "selfcheck.db") as db:
        service = IntegrityService(db)
        baseline = service.create_baseline(root, "self-check")
        (root / "a.txt").write_text("changed", encoding="utf-8")
        compare = service.compare_with_baseline(baseline.run.run_id)
        counts = {k.value: v for k, v in compare.counts.items() if v}
        report = verify_database(db)
        if not report.ok:
            raise AssertionError(f"database verification failed: {report.findings}")
        if counts.get("modified") != 1:
            raise AssertionError(f"unexpected comparison result {counts}")
        return f"baseline + comparison sealed, {report.rows_checked} rows verified, {counts}"


def _monitoring_and_risk(work: Path) -> str:
    from asgard.services.monitor_service import MonitorService
    from asgard.services.risk_service import RiskService
    from asgard.storage.database import Database

    root = work / "watched"
    root.mkdir()
    (root / "tool.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    with Database(work / "monitor.db") as db:
        service = MonitorService(db)
        monitor_id = service.add(root)
        assert monitor_id is not None
        baseline = service.monitors()[0].baseline_run_id
        (root / "tool.sh").write_text("#!/bin/sh\necho changed\n", encoding="utf-8")
        check = service.check(monitor_id)
        if check is None or not check.is_news or check.counts.get("modified") != 1:
            raise AssertionError(f"the change was not noticed: {check}")
        risk = RiskService(db).assess(root, baseline_run_id=baseline)
    levels = [i.assessment.level.value for i in risk.items]
    if levels != ["medium"]:
        raise AssertionError(f"unexpected risk levels {levels}")
    return "a changed program was noticed and rated medium"


def _signatures(_work: Path) -> str:
    from asgard.modules.signature import authenticode, availability

    ok, reason = availability()
    if not ok:
        raise AssertionError(reason)
    roots = authenticode.default_roots()
    if len(roots) < 100:
        raise AssertionError(f"only {len(roots)} Microsoft roots loaded")
    return f"{reason}, {len(roots)} trusted roots"


def _reports(work: Path) -> str:
    from asgard.core.enums import ReportFormat
    from asgard.services.report_service import ReportService
    from asgard.storage.database import Database

    with Database(work / "selfcheck.db") as db:
        run_id = db.conn.execute(
            "SELECT id FROM analysis_runs ORDER BY started_at DESC LIMIT 1"
        ).fetchone()
        if run_id is None:
            raise AssertionError("no run to report (the analysis check failed)")
        files = ReportService(db).export(
            run_id[0], [ReportFormat.PDF, ReportFormat.JSON, ReportFormat.CSV], work / "reports"
        )
    sizes = ", ".join(f"{Path(f.path).suffix[1:]} {os.path.getsize(f.path)} B" for f in files)
    return sizes


def _fonts(_work: Path) -> str:
    from asgard.reporting.pdf_exporter import find_fonts
    from asgard.resources import FONT_FILES, font_path

    missing = [name for name in FONT_FILES if not font_path(name).is_file()]
    if missing:
        raise AssertionError(f"missing fonts: {missing}")
    fonts = find_fonts()
    if not fonts.unicode:
        raise AssertionError("PDF fell back to built-in Latin-1 fonts")
    return "Inter and JetBrains Mono present; PDF uses Unicode fonts"


def _yara(work: Path) -> str:
    from asgard.modules.yara_scan import RuleSet, YaraScanner, availability
    from asgard.platform import get_platform_adapter
    from asgard.resources import sample_rules_path

    ok, reason = availability()
    if not ok:
        raise _UnavailableError(reason)
    rules = RuleSet.load(sample_rules_path())
    sample = work / "pdf-like.bin"
    sample.write_bytes(b"%PDF-1.7 self-check")
    result = YaraScanner(get_platform_adapter(), rules).scan(str(sample))
    names = [m.rule for m in result.matches]
    if names != ["Sample_PDF_Document"]:
        raise AssertionError(f"unexpected matches {names}")
    return f"{reason}, {rules.rule_count} sample rules compiled and matched"


def _gui(work: Path) -> str:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from asgard.app import create_application
    from asgard.config.settings import Settings, SettingsStore
    from asgard.gui.context import AppContext
    from asgard.gui.icons import logo_pixmap
    from asgard.gui.main_window import PAGE_NAMES, MainWindow

    app = create_application([sys.argv[0]])
    if logo_pixmap(32).isNull() or logo_pixmap(32, white=True).isNull():
        raise AssertionError("logo images missing from the installation")
    store = SettingsStore(work / "config" / "settings.json")
    store.save(Settings(database_path=str(work / "gui.db")))
    window = MainWindow(AppContext(store))
    window.show()
    for index in range(len(PAGE_NAMES)):
        window.show_page(index)
        app.processEvents()
    families = window.font().family()
    window.close()
    return f"{len(PAGE_NAMES)} pages built on '{app.platformName()}' ({families})"
