"""Background jobs through the real pages: baseline, compare, cancel, metadata."""

from __future__ import annotations

from pathlib import Path

from pytestqt.qtbot import QtBot

from asgard.core.enums import ChangeType
from asgard.gui.context import AppContext
from asgard.gui.main_window import MainWindow
from asgard.gui.pages.dashboard import DashboardPage
from asgard.gui.pages.file_integrity import FileIntegrityPage
from asgard.gui.pages.metadata import MetadataPage

JOB_TIMEOUT = 20_000


def _integrity(window: MainWindow) -> FileIntegrityPage:
    window.open_page("File Integrity")
    page = window.page("File Integrity")
    assert isinstance(page, FileIntegrityPage)
    return page


def _wait_idle(qtbot: QtBot, context: AppContext) -> None:
    qtbot.waitUntil(lambda: not context.busy, timeout=JOB_TIMEOUT)


def test_baseline_compare_flow(
    qtbot: QtBot, window: MainWindow, context: AppContext, sample_tree: Path
) -> None:
    page = _integrity(window)
    page.baseline_path.set_path(str(sample_tree))
    page.baseline_name.setText("lab")
    page.create_button.click()
    assert context.busy and not page.create_button.isEnabled()
    _wait_idle(qtbot, context)
    assert page.banner.kind == "success", page.banner.label.text()
    assert page.baseline_combo.count() == 1

    (sample_tree / "a.txt").write_bytes(b"changed")
    (sample_tree / "added.txt").write_bytes(b"new")
    page.compare_button.click()
    _wait_idle(qtbot, context)
    assert page.banner.kind == "info"
    statuses = {r["rel_path"]: r["change_type"] for r in page.model.rows}
    assert statuses["a.txt"] == ChangeType.MODIFIED.value
    assert statuses["added.txt"] == ChangeType.ADDED.value
    # Unchanged rows are hidden by default but still present in the model.
    visible = page.proxy.rowCount()
    assert visible < len(page.model.rows)
    page.filter_buttons[ChangeType.UNCHANGED].setChecked(True)
    assert page.proxy.rowCount() == len(page.model.rows)
    assert page.filter_buttons[ChangeType.ADDED].text().endswith("1")

    page.search.setText("a.txt")
    page.table.selectRow(0)
    detail = page.detail.toPlainText()
    assert "Content changed and the size changed by +2 bytes." in detail
    assert "Content (SHA-256)" in detail and "What it means" in detail

    page.clear_results()
    assert page.model.rows == [] and page.detail.toPlainText() == ""
    assert not page.banner.isVisible()
    assert page.filter_buttons[ChangeType.ADDED].text() == "+ Added"
    assert page.baseline_combo.count() > 0  # recorded baselines are not touched

    window.open_page("Dashboard")
    dashboard = window.page("Dashboard")
    assert isinstance(dashboard, DashboardPage)
    assert dashboard.chart_view.isVisibleTo(dashboard)
    assert dashboard.total_runs.value.text() == "2"


def test_cancel_keeps_interface_responsive(
    qtbot: QtBot, window: MainWindow, context: AppContext, tmp_path: Path
) -> None:
    big = tmp_path / "big"
    for d in range(30):
        folder = big / f"d{d:02d}"
        folder.mkdir(parents=True)
        for f in range(150):
            (folder / f"f{f:03d}.bin").write_bytes(b"x" * 2048)
    page = _integrity(window)
    page.baseline_path.set_path(str(big))
    page.baseline_name.setText("big")
    page.create_button.click()
    job = context.current_job
    assert job is not None
    # Progress arriving in the GUI thread proves the event loop keeps running.
    with qtbot.waitSignal(job.signals.progress, timeout=JOB_TIMEOUT):
        pass
    assert page.progress.isVisible()
    assert "entries" in page.progress.counters.text()
    page.progress.cancel_button.click()
    _wait_idle(qtbot, context)
    assert page.banner.kind == "warning"
    assert "cancelled" in page.banner.label.text().lower()
    assert page.baseline_combo.count() == 0  # a cancelled scan is not offered as baseline
    assert not page.progress.isVisible()


def test_failed_job_shows_error(qtbot: QtBot, window: MainWindow, context: AppContext,
                                tmp_path: Path) -> None:  # fmt: skip
    page = _integrity(window)
    page.baseline_path.set_path(str(tmp_path / "does-not-exist"))
    page.baseline_name.setText("x")
    page.create_button.click()
    _wait_idle(qtbot, context)
    assert page.banner.kind == "error"
    assert "VANISHED" in page.banner.label.text()


def test_form_validation(window: MainWindow, context: AppContext) -> None:
    page = _integrity(window)
    page.create_button.click()
    assert page.banner.kind == "warning"
    assert not context.busy


def test_metadata_page(
    qtbot: QtBot, window: MainWindow, context: AppContext, sample_tree: Path
) -> None:
    window.open_page("Metadata Analysis")
    page = window.page("Metadata Analysis")
    assert isinstance(page, MetadataPage)
    page.path.set_path(str(sample_tree))
    page.run_button.click()
    _wait_idle(qtbot, context)
    assert page.banner.kind == "success"
    assert len(page.model.rows) == 7
    page.table.selectRow(0)
    assert "MIME type" in page.detail.toPlainText()
