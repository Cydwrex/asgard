"""Evidence and Reports pages through real background jobs."""

from __future__ import annotations

import os
from pathlib import Path

from pytestqt.qtbot import QtBot

from asgard.core.enums import ReportFormat
from asgard.gui.context import AppContext
from asgard.gui.main_window import PAGE_NAMES, MainWindow
from asgard.gui.pages.evidence import EvidencePage
from asgard.gui.pages.reports import ReportsPage

JOB_TIMEOUT = 20_000


def _page(window: MainWindow, name: str) -> object:
    window.show_page(PAGE_NAMES.index(name))
    return window.page(name)


def _wait_idle(qtbot: QtBot, context: AppContext) -> None:
    qtbot.waitUntil(lambda: not context.busy, timeout=JOB_TIMEOUT)


def test_evidence_acquire_then_reverify(
    qtbot: QtBot, window: MainWindow, context: AppContext, sample_tree: Path
) -> None:
    page = _page(window, "Evidence Analysis")
    assert isinstance(page, EvidencePage)
    assert not page.reverify_button.isEnabled()  # nothing recorded yet

    page.start_acquire()
    assert page.banner.kind == "warning"  # no sources

    page.add_sources([str(sample_tree / "a.txt"), str(sample_tree / "sub"),
                      str(sample_tree / "a.txt")])  # fmt: skip
    assert page.source_paths() == [str(sample_tree / "a.txt"), str(sample_tree / "sub")]
    page.case_label.setText("CASE-1")
    page.acquire_button.click()
    _wait_idle(qtbot, context)
    assert page.banner.kind == "success", page.banner.label.text()
    assert {r["status"] for r in page.model.rows} == {"verified"}
    assert len(page.model.rows) == 3
    page.table.selectRow(0)
    assert "Before:" in page.detail.toPlainText() and "sha256" in page.detail.toPlainText()

    assert page.runs.count() == 1 and "CASE-1" in page.runs.itemText(0)
    (sample_tree / "a.txt").write_bytes(b"tampered")
    page.reverify_button.click()
    _wait_idle(qtbot, context)
    assert page.banner.kind == "error"
    statuses = {Path(r["source"]).name: r["status"] for r in page.model.rows}
    assert statuses["a.txt"] == "mismatch" and statuses["c.txt"] == "verified"


def test_verified_copy_needs_a_folder(window: MainWindow, sample_tree: Path) -> None:
    page = _page(window, "Evidence Analysis")
    assert isinstance(page, EvidencePage)
    page.add_sources([str(sample_tree / "a.txt")])
    page.with_copy.setChecked(True)
    assert page.copy_dir.isEnabled()
    page.start_acquire()
    assert page.banner.kind == "warning"


def test_reports_generate_and_verify(
    qtbot: QtBot, window: MainWindow, context: AppContext, sample_tree: Path, tmp_path: Path
) -> None:
    evidence = _page(window, "Evidence Analysis")
    assert isinstance(evidence, EvidencePage)
    evidence.add_sources([str(sample_tree / "a.txt")])
    evidence.acquire_button.click()
    _wait_idle(qtbot, context)

    page = _page(window, "Reports")
    assert isinstance(page, ReportsPage)
    assert page.selected_formats() == [ReportFormat.PDF, ReportFormat.JSON]
    page.generate()
    assert page.banner.kind == "warning"  # no run selected

    page.runs_table.selectRow(0)
    page.out_dir.set_path(str(tmp_path / "out"))
    page.format_boxes[ReportFormat.CSV].setChecked(True)
    page.generate_button.click()
    _wait_idle(qtbot, context)
    assert page.banner.kind == "success", page.banner.label.text()
    files = sorted(os.listdir(tmp_path / "out"))
    assert [Path(f).suffix for f in files] == [".csv", ".json", ".pdf"]
    assert page.reports_model.rowCount() == 3

    page.reports_table.selectRow(0)
    assert page.verify_button.isEnabled()
    page.verify_selected()
    assert page.banner.kind == "success"
    report = page.selected_report()
    assert report is not None
    Path(report.file_path).write_bytes(b"edited")
    page.verify_selected()
    assert page.banner.kind == "error" and "differs" in page.banner.label.text()
