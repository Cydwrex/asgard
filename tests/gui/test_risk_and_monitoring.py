"""Risk Assessment and Folder Monitoring pages, the tray and the closing question."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from PySide6.QtGui import QCloseEvent
from pytestqt.qtbot import QtBot

from asgard.gui.context import AppContext
from asgard.gui.main_window import MainWindow, WindowManager
from asgard.gui.pages.monitoring import MonitoringPage
from asgard.gui.pages.risk import RiskPage
from asgard.gui.pages.signature import SignaturePage
from asgard.services.monitor_service import MonitorService

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "pe"
JOB_TIMEOUT = 20_000


def _idle(qtbot: QtBot, context: AppContext) -> None:
    qtbot.waitUntil(
        lambda: not context.busy and context.monitoring.checking_id is None, timeout=JOB_TIMEOUT
    )


def _watch(qtbot: QtBot, window: MainWindow, folder: Path) -> MonitoringPage:
    window.open_page("Folder Monitoring")
    page = window.page("Folder Monitoring")
    assert isinstance(page, MonitoringPage)
    page.path.set_path(str(folder))
    page.add_button.click()
    _idle(qtbot, window.context)
    return page


def test_risk_page(qtbot: QtBot, window: MainWindow, context: AppContext, tmp_path: Path) -> None:
    folder = tmp_path / "bin"
    folder.mkdir()
    shutil.copy(FIXTURES / "app_v2_signed.exe", folder / "signed.exe")
    shutil.copy(FIXTURES / "app_v1.exe", folder / "plain.exe")
    (folder / "a.txt").write_text("x")
    window.open_page("Risk Assessment")
    page = window.page("Risk Assessment")
    assert isinstance(page, RiskPage)
    assert not page.revocation.isChecked()  # never online without being asked
    page.start()
    assert page.banner.kind == "warning"
    page.path.set_path(str(folder))
    page.run_button.click()
    _idle(qtbot, context)
    # The test root is not trusted by default, so the signed file is a warning.
    assert [(r["rel_path"], r["level"]) for r in page.model.rows] == [
        ("signed.exe", "medium"),
        ("a.txt", "unknown"),
        ("plain.exe", "low"),
    ]
    assert page.proxy.index(0, 0).data() == "signed.exe"  # highest level on top
    page.table.selectRow(0)
    detail = page.detail.toPlainText()
    assert "Risk level: ! Medium" in detail and "certificate is not trusted" in detail
    page.clear_results()
    assert page.model.rows == []


def test_monitoring_page(qtbot: QtBot, window: MainWindow, sample_tree: Path) -> None:
    page = _watch(qtbot, window, sample_tree)
    assert page.banner.kind == "success"
    assert page.model.rows[0]["state"] == "waiting"
    assert "Watching 1" in window.monitor_label.text()
    assert not page.accept_button.isEnabled()

    (sample_tree / "a.txt").write_bytes(b"changed")
    page.check_button.click()
    _idle(qtbot, window.context)
    assert page.model.rows[0]["state"] == "changes_found"
    assert page.model.rows[0]["changes"] == "1 modified"
    assert page.banner.kind == "warning" and "1 modified" in page.banner.label.text()
    assert "Modified  a.txt" in page.detail.toPlainText()

    page.accept_button.click()
    _idle(qtbot, window.context)
    assert page.model.rows[0]["state"] == "unchanged"
    page.pause_button.click()
    assert page.model.rows[0]["state"] == "paused" and page.pause_button.text() == "Resume"
    assert window.monitor_label.text() == ""
    page.remove_button.click()
    assert page.model.rows == [] and page.detail.toPlainText() == ""


def test_due_folder_is_checked_and_news_shows_on_any_page(
    qtbot: QtBot, window: MainWindow, sample_tree: Path
) -> None:
    _watch(qtbot, window, sample_tree)
    window.open_page("Reports")
    (sample_tree / "new.txt").write_bytes(b"x")
    with window.context.open_database() as db:
        db.conn.execute("UPDATE monitors SET last_checked_at = '2020-01-01T00:00:00.000000Z'")
    window.context.monitoring.tick()
    _idle(qtbot, window.context)
    banner = window.page("Reports").banner
    assert banner.isVisible() and "1 added" in banner.label.text()


def test_checks_wait_for_a_running_analysis(
    qtbot: QtBot, window: MainWindow, sample_tree: Path
) -> None:
    _watch(qtbot, window, sample_tree)
    window.verify_database()
    window.context.monitoring.check_now(1)
    assert window.context.monitoring.checking_id is None  # queued, not lost
    _idle(qtbot, window.context)
    window.context.monitoring.tick()
    assert window.context.monitoring.checking_id == 1
    _idle(qtbot, window.context)


def test_broken_check_is_not_retried_at_once(
    qtbot: QtBot, window: MainWindow, sample_tree: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _watch(qtbot, window, sample_tree)
    calls = []

    def broken(*_args: object, **_kwargs: object) -> None:
        calls.append(1)
        raise RuntimeError("disk full")

    monkeypatch.setattr(MonitorService, "check", broken)
    with window.context.open_database() as db:
        db.conn.execute("UPDATE monitors SET last_checked_at = NULL")
    window.context.monitoring.tick()
    _idle(qtbot, window.context)
    qtbot.wait(200)
    window.context.monitoring.tick()
    assert len(calls) == 1


@pytest.mark.parametrize(("answer", "hidden"), [(True, True), (None, False)])
def test_closing_while_watching(
    window: MainWindow, monkeypatch: pytest.MonkeyPatch, answer: bool | None, hidden: bool
) -> None:
    monkeypatch.setattr(window.tray, "isVisible", lambda: True)
    monkeypatch.setattr(window, "_stay_in_tray", lambda: answer)
    event = QCloseEvent()
    window.closeEvent(event)
    assert not event.isAccepted()
    assert window.isHidden() is hidden
    window.restore()
    assert window.isVisible()
    monkeypatch.setattr(window, "_stay_in_tray", lambda: False)  # "Quit"
    event = QCloseEvent()
    window.closeEvent(event)
    assert event.isAccepted()
    assert not window.context.monitoring._timer.isActive()


def test_language_switch_stops_the_old_schedule(qtbot: QtBot, context: AppContext) -> None:
    manager = WindowManager(context.store)
    first = manager.window
    assert first is not None
    schedule = first.context.monitoring._timer
    active = []
    first.destroyed.connect(lambda: active.append("gone"))
    assert schedule.isActive()
    manager._open(verify_on_start=False)
    second = manager.window
    assert second is not None and second is not first
    qtbot.addWidget(second)
    assert not schedule.isActive()
    assert second.context.monitoring._timer.isActive()
    second.context.monitoring.stop()


def test_signature_page_asks_online_only_when_ticked(window: MainWindow) -> None:
    page = window.page("Digital Signature")
    assert isinstance(page, SignaturePage)
    assert not page.revocation.isChecked()
    assert "Files are never sent" in page.revocation.toolTip()
