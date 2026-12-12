"""Software Comparison, Digital Signature and YARA Scanner pages."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from pytestqt.qtbot import QtBot

from asgard.gui.context import AppContext
from asgard.gui.main_window import PAGE_NAMES, MainWindow
from asgard.gui.pages.signature import SignaturePage
from asgard.gui.pages.software_comparison import SoftwareComparisonPage
from asgard.modules.signature import availability

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "pe"
JOB_TIMEOUT = 20_000


def test_compare_two_versions(
    qtbot: QtBot, window: MainWindow, context: AppContext, tmp_path: Path
) -> None:
    old, new = tmp_path / "v1", tmp_path / "v2"
    old.mkdir()
    new.mkdir()
    shutil.copy(FIXTURES / "app_v1.exe", old / "app.exe")
    shutil.copy(FIXTURES / "app_v2.exe", new / "app.exe")
    (new / "extra.txt").write_text("x")
    window.show_page(PAGE_NAMES.index("Software Comparison"))
    page = window.page("Software Comparison")
    assert isinstance(page, SoftwareComparisonPage)
    page.start()
    assert page.banner.kind == "warning"  # both versions required

    page.old_path.set_path(str(old))
    page.new_path.set_path(str(new))
    page.old_label.setText("1.0")
    page.new_label.setText("1.1")
    page.check_signatures.setChecked(False)
    page.compare_button.click()
    qtbot.waitUntil(lambda: not context.busy, timeout=JOB_TIMEOUT)
    assert page.banner.kind == "info", page.banner.label.text()
    rows = {r["rel_path"]: r for r in page.model.rows}
    assert rows["app.exe"]["change_type"] == "modified" and rows["app.exe"]["pe"] >= 1
    assert rows["extra.txt"]["change_type"] == "added"
    page.search.setText("app.exe")
    page.table.selectRow(0)
    detail = page.detail.toPlainText()
    assert "Program structure differences" in detail
    assert "Version resource FileVersion" in detail
    assert "A new build" in detail


def test_signature_page_states_availability(window: MainWindow) -> None:
    window.show_page(PAGE_NAMES.index("Digital Signature"))
    page = window.page("Digital Signature")
    assert isinstance(page, SignaturePage)
    available, _reason = availability()
    assert page.run_button.isEnabled() is available
    if not available:
        assert page.banner.kind == "warning"
        assert "Not available" in page.banner.label.text()


@pytest.mark.skipif(not availability()[0], reason=availability()[1])
def test_signature_page_runs_when_available(
    qtbot: QtBot, window: MainWindow, context: AppContext, tmp_path: Path
) -> None:
    folder = tmp_path / "bin"
    folder.mkdir()
    shutil.copy(FIXTURES / "app_v2_signed.exe", folder / "signed.exe")
    shutil.copy(FIXTURES / "app_v1.exe", folder / "plain.exe")
    window.show_page(PAGE_NAMES.index("Digital Signature"))
    page = window.page("Digital Signature")
    assert isinstance(page, SignaturePage)
    page.path.set_path(str(folder))
    page.run_button.click()
    qtbot.waitUntil(lambda: not context.busy, timeout=JOB_TIMEOUT)
    statuses = {r["rel_path"]: r["status"] for r in page.model.rows}
    # Default trust anchors: the self-signed test root is not trusted.
    assert statuses == {"plain.exe": "not_signed", "signed.exe": "untrusted"}
    page.table.selectRow(0)
    assert "Signer:" in page.detail.toPlainText()


# --- YARA Scanner (phase 7) ------------------------------------------------------------

YARA_RULES = Path(__file__).resolve().parent.parent / "fixtures" / "yara"


def test_yara_page_states_availability(window: MainWindow) -> None:
    from asgard.gui.pages.yara import YaraPage
    from asgard.modules.yara_scan import availability as yara_availability

    window.show_page(PAGE_NAMES.index("YARA Scanner"))
    page = window.page("YARA Scanner")
    assert isinstance(page, YaraPage)
    available, _reason = yara_availability()
    assert page.run_button.isEnabled() is available
    if not available:
        assert page.banner.kind == "warning" and "not installed" in page.banner.label.text()


def test_yara_page_scans_when_available(
    qtbot: QtBot, window: MainWindow, context: AppContext, tmp_path: Path
) -> None:
    from asgard.gui.pages.yara import YaraPage
    from asgard.modules.yara_scan import availability as yara_availability

    if not yara_availability()[0]:
        pytest.skip(yara_availability()[1])
    folder = tmp_path / "scan"
    folder.mkdir()
    (folder / "hit.txt").write_text("ASGARD-TEST-MARKER")
    (folder / "clean.txt").write_text("nothing")
    window.show_page(PAGE_NAMES.index("YARA Scanner"))
    page = window.page("YARA Scanner")
    assert isinstance(page, YaraPage)
    page.start()
    assert page.banner.kind == "warning"  # target and rules are required
    page.path.set_path(str(folder))
    page.rules.set_path(str(YARA_RULES))
    page.run_button.click()
    qtbot.waitUntil(lambda: not context.busy, timeout=JOB_TIMEOUT)
    statuses = {r["rel_path"]: r["status"] for r in page.model.rows}
    assert statuses == {"hit.txt": "matched", "clean.txt": "no_match"}
    assert page.model.rows[0]["rel_path"] == "hit.txt"  # matches first
    page.table.selectRow(0)
    detail = page.detail.toPlainText()
    assert "Rule: Asgard_Test_Marker" in detail and "$marker at offset 0" in detail
    assert "1 with matches" in page.banner.label.text()
