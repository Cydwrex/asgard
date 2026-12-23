"""Main window, navigation, settings and history."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel
from pytestqt.qtbot import QtBot

from asgard.config.settings import Settings, SettingsStore
from asgard.gui import i18n
from asgard.gui.context import AppContext
from asgard.gui.main_window import NAV_PAGES, PAGE_NAMES, MainWindow, WindowManager
from asgard.gui.pages.about import AboutPage
from asgard.gui.pages.dashboard import DashboardPage
from asgard.gui.pages.history import HistoryPage
from asgard.gui.pages.settings import SettingsPage
from asgard.gui.theme.tokens import COLORS, STATUS_STYLES, contrast_ratio


def test_sidebar_reaches_every_module_page(window: MainWindow) -> None:
    assert len(NAV_PAGES) == 11
    assert "Settings" not in NAV_PAGES and "About" not in NAV_PAGES
    for name in NAV_PAGES:
        window.nav.setCurrentRow(window._nav_rows[name])
        assert window.stack.currentWidget() is window.page(name)
        assert window.current_page_name() == name


def test_section_headings_cannot_be_selected(window: MainWindow) -> None:
    headings = [
        window.nav.item(row)
        for row in range(window.nav.count())
        if row not in window._nav_rows.values()
    ]
    assert [h.text() for h in headings] == ["ANALYSIS", "RECORDS"]
    assert all(not h.flags() & Qt.ItemFlag.ItemIsSelectable for h in headings)


def test_settings_and_about_open_from_the_top_bar(window: MainWindow) -> None:
    window.settings_button.click()
    assert window.current_page_name() == "Settings"
    assert window.settings_button.isChecked() and not window.about_button.isChecked()
    assert not window.nav.selectedItems()  # nothing in the sidebar is highlighted
    window.about_button.click()
    assert isinstance(window.stack.currentWidget(), AboutPage)
    assert window.about_button.isChecked() and not window.settings_button.isChecked()
    window.nav.setCurrentRow(window._nav_rows["Reports"])
    assert window.current_page_name() == "Reports"
    assert not window.about_button.isChecked()


def test_lab_notice_is_gone_from_the_sidebar(window: MainWindow) -> None:
    texts = [label.text() for label in window.findChildren(QLabel)]
    assert not [t for t in texts if "Education / lab use" in t]


def test_window_has_the_logo_icon(window: MainWindow) -> None:
    assert not window.windowIcon().isNull()


def test_dashboard_shortcuts_open_their_pages(window: MainWindow) -> None:
    dashboard = window.page("Dashboard")
    assert isinstance(dashboard, DashboardPage)
    dashboard.quick_actions["Evidence Analysis"].click()
    assert window.current_page_name() == "Evidence Analysis"
    window.show_page(0)
    dashboard.tiles["YARA Scanner"].click()
    assert window.current_page_name() == "YARA Scanner"
    assert len(dashboard.tiles) == 8


def test_every_page_is_built(window: MainWindow) -> None:
    assert len(window.pages) == len(PAGE_NAMES) == 13
    assert window.yara_label.text() in {"YARA: available", "YARA: not installed"}


def test_settings_roundtrip(window: MainWindow, context: AppContext) -> None:
    page = window.page("Settings")
    assert isinstance(page, SettingsPage)
    window.open_page("Settings")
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
    window.open_page("Analysis History")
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
    assert window.nav.currentRow() == window._nav_rows["Analysis History"]
    assert window.stack.currentIndex() == index


def test_database_is_verified_on_start(qtbot: QtBot, context: AppContext) -> None:
    from asgard.gui.main_window import MainWindow as Window

    win = Window(context, verify_on_start=True)
    qtbot.addWidget(win)
    qtbot.waitUntil(lambda: not context.busy, timeout=15_000)
    assert win.integrity_label.text().startswith("Integrity: verified")


def test_tampered_database_is_reported_on_start(
    qtbot: QtBot, context: AppContext, tmp_path: Path
) -> None:
    from asgard.gui.main_window import MainWindow as Window
    from asgard.services.integrity_service import IntegrityService
    from asgard.storage.database import Database

    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "a.txt").write_text("a")
    with Database(context.database_path) as db:
        IntegrityService(db).create_baseline(tree, "b")
        db.conn.execute("DROP TRIGGER file_records_sealed_update")
        db.conn.execute("UPDATE file_records SET rel_path = 'forged.txt'")
        db.conn.commit()
    win = Window(context, verify_on_start=True)
    qtbot.addWidget(win)
    qtbot.waitUntil(lambda: not context.busy, timeout=15_000)
    assert "problem" in win.integrity_label.text()
    assert win.pages[0].banner.kind == "error"


def test_bundled_fonts_are_registered(window: MainWindow) -> None:
    from PySide6.QtGui import QFontDatabase

    families = set(QFontDatabase.families())
    assert {"Inter", "JetBrains Mono"} <= families


def test_language_switch_rebuilds_the_window_in_turkish(qtbot: QtBot, context: AppContext) -> None:
    manager = WindowManager(context.store)
    first = manager.window
    assert first is not None
    first.show()
    assert first.settings_button.text() == "Settings"
    page = first.page("Settings")
    assert isinstance(page, SettingsPage)
    first.open_page("Settings")
    page.language_combo.setCurrentIndex(page.language_combo.findData("tr"))
    page.save()
    qtbot.waitUntil(lambda: manager.window is not first, timeout=5_000)
    second = manager.window
    assert second is not None
    qtbot.addWidget(second)
    assert i18n.current_language() == "tr"
    assert second.settings_button.text() == "Ayarlar"
    assert second.about_button.text() == "Hakkında"
    assert second.current_page_name() == "Settings"
    assert second.nav.item(0).text() == "Gösterge Paneli"
    assert SettingsStore(context.store.path).load().language == "tr"
    assert second.isVisible()
    second.setFocus()
    second.page("Settings").setFocus()
    qtbot.wait(50)
    assert second.current_page_name() == "Settings"  # focus does not jump to the sidebar


def test_settings_keep_language_when_restoring_defaults(window: MainWindow) -> None:
    page = window.page("Settings")
    assert isinstance(page, SettingsPage)
    page.refresh()
    page.language_combo.setCurrentIndex(page.language_combo.findData("tr"))
    page.restore_defaults()
    assert page.language_combo.currentData() == "tr"


def test_unknown_language_in_settings_file_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "settings.json"
    path.write_text('{"language": "xx"}', encoding="utf-8")
    store = SettingsStore(path)
    assert store.load().language == "en"
    assert store.load_error


def test_file_names_in_messages_are_shown_as_plain_text(window: MainWindow) -> None:
    # Use a banner owned by the window: a parentless widget collected by Python's
    # garbage collector can crash Qt during a later test.
    banner = window.page("File Integrity").banner
    banner.show_message("error", "<b>evil</b><img src='x'>.txt could not be read")
    assert banner.label.textFormat() is Qt.TextFormat.PlainText
    assert "<b>evil</b>" in banner.label.text()
