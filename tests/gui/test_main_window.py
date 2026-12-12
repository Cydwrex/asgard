"""Main window, navigation, settings and history."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtWidgets import QLabel
from pytestqt.qtbot import QtBot

from asgard.config.settings import Settings, SettingsStore
from asgard.gui.context import AppContext
from asgard.gui.main_window import PAGE_NAMES, MainWindow
from asgard.gui.pages.base import PlaceholderPage
from asgard.gui.pages.history import HistoryPage
from asgard.gui.pages.settings import SettingsPage
from asgard.gui.theme.tokens import COLORS, STATUS_STYLES, contrast_ratio


def test_all_ten_pages_are_reachable(window: MainWindow) -> None:
    assert len(PAGE_NAMES) == 10
    for row, name in enumerate(PAGE_NAMES):
        window.nav.setCurrentRow(row)
        assert window.stack.currentWidget() is window.page(name)


def test_unbuilt_modules_say_so_instead_of_faking(window: MainWindow) -> None:
    placeholders = [p for p in window.pages if isinstance(p, PlaceholderPage)]
    assert {p.title for p in placeholders} == {
        "Software Comparison", "Evidence Analysis", "Digital Signature", "YARA Scanner", "Reports",
    }  # fmt: skip
    for page in placeholders:
        assert page.findChild(type(page.banner)) is not None
        label = page.findChild(QLabel, "PlaceholderText")
        assert label is not None
        text = label.text()
        assert "has not been built" in text


def test_settings_roundtrip(window: MainWindow, context: AppContext) -> None:
    page = window.page("Settings")
    assert isinstance(page, SettingsPage)
    window.nav.setCurrentRow(PAGE_NAMES.index("Settings"))
    page.algo_boxes["sha512"].setChecked(False)
    page.excludes.setPlainText("*.tmp\n\nnode_modules\n")
    page.tolerance.setValue(2000)
    page.save()
    assert page.banner.kind == "success"
    reloaded = SettingsStore(context.store.path).load()
    assert reloaded.algorithms == ("sha256",)
    assert reloaded.exclude_patterns == ("*.tmp", "node_modules")
    assert reloaded.compare_options().time_tolerance_ns == 2_000_000_000


def test_settings_reject_invalid_values(window: MainWindow, context: AppContext) -> None:
    page = window.page("Settings")
    assert isinstance(page, SettingsPage)
    page.refresh()
    for box in page.algo_boxes.values():
        box.setChecked(False)
    page.save()
    assert page.banner.kind == "error"
    assert context.settings.algorithms == ("sha256", "sha512")  # unchanged


def test_broken_settings_file_falls_back_to_defaults(tmp_path: Path) -> None:
    path = tmp_path / "settings.json"
    path.write_text("{not json", encoding="utf-8")
    store = SettingsStore(path)
    assert store.load() == Settings()
    assert store.load_error is not None


def test_history_verify_on_empty_database(window: MainWindow) -> None:
    page = window.page("Analysis History")
    assert isinstance(page, HistoryPage)
    window.nav.setCurrentRow(PAGE_NAMES.index("Analysis History"))
    page.verify()
    assert page.banner.kind == "success"
    assert "Database verified" in page.banner.label.text()


def test_theme_contrast_meets_wcag_aa() -> None:
    for text in ("text.primary", "text.secondary"):
        for bg in ("bg.base", "bg.surface", "bg.elevated"):
            assert contrast_ratio(COLORS[text], COLORS[bg]) >= 4.5, (text, bg)
    assert contrast_ratio(COLORS["text.on_accent"], COLORS["accent"]) >= 4.5
    for key, style in STATUS_STYLES.items():
        for bg in ("bg.base", "bg.surface", "bg.elevated"):
            assert contrast_ratio(style.color, COLORS[bg]) >= 4.5, (key, bg)
        assert style.symbol and style.label  # colour is never the only signal


def test_window_title(qtbot: QtBot, window: MainWindow) -> None:
    assert "Asgard" in window.windowTitle()


def test_show_page_keeps_navigation_in_sync(window: MainWindow) -> None:
    """Switching pages from code also moves the navigation highlight."""
    index = PAGE_NAMES.index("Analysis History")
    window.show_page(index)
    assert window.nav.currentRow() == index
    assert window.stack.currentIndex() == index
