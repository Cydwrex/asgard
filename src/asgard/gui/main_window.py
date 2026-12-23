"""Main window: sidebar navigation, page stack and status bar."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QObject, QSize, Qt, QThreadPool, QTimer
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMenu,
    QMessageBox,
    QStackedWidget,
    QSystemTrayIcon,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from asgard import APP_NAME, __version__
from asgard.config.settings import SettingsStore
from asgard.core.progress import CancellationToken
from asgard.gui.context import AppContext
from asgard.gui.explain import monitor_message
from asgard.gui.i18n import N_, set_language, tr
from asgard.gui.icons import app_icon, gear_icon, info_icon, logo_pixmap
from asgard.gui.pages.about import AboutPage
from asgard.gui.pages.base import Page
from asgard.gui.pages.dashboard import DashboardPage
from asgard.gui.pages.evidence import EvidencePage
from asgard.gui.pages.file_integrity import FileIntegrityPage
from asgard.gui.pages.history import HistoryPage
from asgard.gui.pages.metadata import MetadataPage
from asgard.gui.pages.monitoring import MonitoringPage
from asgard.gui.pages.reports import ReportsPage
from asgard.gui.pages.risk import RiskPage
from asgard.gui.pages.settings import SettingsPage
from asgard.gui.pages.signature import SignaturePage
from asgard.gui.pages.software_comparison import SoftwareComparisonPage
from asgard.gui.pages.yara import YaraPage
from asgard.gui.theme.tokens import COLORS, STATUS_STYLES
from asgard.services.monitor_service import MonitorCheck
from asgard.services.yara_service import yara_available
from asgard.storage.database import Database
from asgard.storage.verify import IntegrityReport, verify_database

PAGE_NAMES = (
    "Dashboard",
    "File Integrity",
    "Software Comparison",
    "Evidence Analysis",
    "Metadata Analysis",
    "Digital Signature",
    "YARA Scanner",
    "Risk Assessment",
    "Folder Monitoring",
    "Analysis History",
    "Reports",
    "Settings",
    "About",
)
"""Every page, in stack order. Settings and About open from the top bar."""

NAV_SECTIONS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("", ("Dashboard",)),
    (N_("ANALYSIS"), ("File Integrity", "Software Comparison", "Evidence Analysis",
                      "Metadata Analysis", "Digital Signature", "YARA Scanner",
                      "Risk Assessment", "Folder Monitoring")),
    (N_("RECORDS"), ("Analysis History", "Reports")),
)  # fmt: skip
"""Sidebar groups: an optional section heading and the pages under it."""

NAV_PAGES = tuple(name for _, names in NAV_SECTIONS for name in names)

PAGE_TITLES = {
    "Dashboard": N_("Dashboard"),
    "File Integrity": N_("File Integrity"),
    "Software Comparison": N_("Software Comparison"),
    "Evidence Analysis": N_("Evidence Analysis"),
    "Metadata Analysis": N_("Metadata Analysis"),
    "Digital Signature": N_("Digital Signature"),
    "YARA Scanner": N_("YARA Scanner"),
    "Risk Assessment": N_("Risk Assessment"),
    "Folder Monitoring": N_("Folder Monitoring"),
    "Analysis History": N_("Analysis History"),
    "Reports": N_("Reports"),
    "Settings": N_("Settings"),
    "About": N_("About"),
}
"""Display names (translated when shown); PAGE_NAMES stay stable identifiers."""


class MainWindow(QMainWindow):
    """Top-level window: navy sidebar, top bar with Settings/About, page stack."""

    def __init__(self, context: AppContext, *, verify_on_start: bool = False) -> None:
        """``verify_on_start`` checks the database integrity in the background."""
        super().__init__()
        self.context = context
        self.setWindowTitle(
            f"{APP_NAME} · {tr('Digital Forensics & Software Integrity Analyzer')}"
        )
        self.setWindowIcon(app_icon())
        self.resize(1360, 860)
        self.setMinimumSize(1100, 700)

        root = QWidget()
        layout = QHBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self._build_sidebar())

        main = QWidget()
        column = QVBoxLayout(main)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(0)
        column.addWidget(self._build_top_bar())
        self.stack = QStackedWidget()
        column.addWidget(self.stack, 1)
        layout.addWidget(main, 1)
        self.setCentralWidget(root)

        dashboard = DashboardPage(context)
        dashboard.navigate.connect(self.open_page)
        built: dict[str, Page] = {
            "Dashboard": dashboard,
            "File Integrity": FileIntegrityPage(context),
            "Metadata Analysis": MetadataPage(context),
            "Analysis History": HistoryPage(context),
            "Evidence Analysis": EvidencePage(context),
            "Reports": ReportsPage(context),
            "Software Comparison": SoftwareComparisonPage(context),
            "Digital Signature": SignaturePage(context),
            "YARA Scanner": YaraPage(context),
            "Risk Assessment": RiskPage(context),
            "Folder Monitoring": MonitoringPage(context),
            "Settings": SettingsPage(context),
            "About": AboutPage(context),
        }
        self.pages: list[Page] = []
        for name in PAGE_NAMES:
            self.pages.append(built[name])
            self.stack.addWidget(built[name])
        self.nav.itemSelectionChanged.connect(self._nav_selection_changed)

        self.job_label = QLabel(tr("Idle"))
        self.statusBar().addWidget(self.job_label, 1)
        self.db_label = QLabel()
        for label in (self.job_label, self.db_label):  # show paths and titles literally
            label.setTextFormat(Qt.TextFormat.PlainText)
        self.statusBar().addPermanentWidget(self.db_label)
        self._show_database_path()
        self.monitor_label = QLabel()
        self.statusBar().addPermanentWidget(self.monitor_label)
        yara_ok, yara_reason = yara_available()
        self.yara_label = QLabel(tr("YARA: available") if yara_ok else tr("YARA: not installed"))
        self.yara_label.setToolTip(yara_reason)
        self.statusBar().addPermanentWidget(self.yara_label)
        self.integrity_label = QLabel(tr("Integrity: not checked yet"))
        self.integrity_label.setToolTip(
            tr("Analysis History > Verify database checks it any time.")
        )
        self.statusBar().addPermanentWidget(self.integrity_label)
        context.job_started.connect(self._job_started)
        context.job_finished.connect(self._job_finished)
        context.data_changed.connect(self._refresh_current)
        context.settings_changed.connect(self._show_database_path)
        self._build_tray()
        context.monitoring.state_changed.connect(self._monitoring_changed)
        context.monitoring.checked.connect(self._monitor_checked)
        context.monitoring.start()
        self.show_page(0)
        if verify_on_start:
            self.verify_database()

    # ------------------------------------------------------------------ layout

    def _build_sidebar(self) -> QWidget:
        sidebar = QWidget()
        sidebar.setObjectName("Sidebar")
        sidebar.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        sidebar.setFixedWidth(258)
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(0, 18, 0, 12)
        side.setSpacing(4)
        brand = QHBoxLayout()
        brand.setContentsMargins(18, 0, 12, 10)
        brand.setSpacing(10)
        logo = QLabel()
        logo.setObjectName("SidebarLogo")
        logo.setPixmap(logo_pixmap(52, white=True))
        names = QVBoxLayout()
        names.setSpacing(0)
        title = QLabel(APP_NAME)
        title.setObjectName("AppTitle")
        subtitle = QLabel(tr("Forensics & Integrity · v{version}", version=__version__))
        subtitle.setObjectName("AppSubtitle")
        names.addStretch(1)
        names.addWidget(title)
        names.addWidget(subtitle)
        names.addStretch(1)
        brand.addWidget(logo)
        brand.addLayout(names, 1)
        side.addLayout(brand)

        self.nav = QListWidget()
        self.nav.setObjectName("Nav")
        self.nav.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._nav_rows: dict[str, int] = {}
        for heading, names_ in NAV_SECTIONS:
            if heading:
                item = QListWidgetItem(tr(heading))
                item.setFlags(Qt.ItemFlag.NoItemFlags)  # a label, not a destination
                self.nav.addItem(item)
            for name in names_:
                self._nav_rows[name] = self.nav.count()
                self.nav.addItem(QListWidgetItem(tr(PAGE_TITLES[name])))
        side.addWidget(self.nav, 1)
        return sidebar

    def _build_top_bar(self) -> QWidget:
        bar = QWidget()
        bar.setObjectName("TopBar")
        bar.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        row = QHBoxLayout(bar)
        row.setContentsMargins(24, 8, 16, 8)
        caption = QLabel(tr("Digital Forensics & Software Integrity Analyzer"))
        caption.setObjectName("TopBarTitle")
        row.addWidget(caption, 1)
        self.about_button = QToolButton()
        self.about_button.setObjectName("TopBarButton")
        self.about_button.setText(tr("About"))
        self.about_button.setIcon(info_icon(COLORS["accent"]))
        self.about_button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.about_button.setCheckable(True)
        self.about_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.about_button.clicked.connect(lambda: self.open_page("About"))
        self.settings_button = QToolButton()
        self.settings_button.setObjectName("TopBarButton")
        self.settings_button.setText(tr("Settings"))
        self.settings_button.setToolTip(tr("Settings"))
        self.settings_button.setIcon(gear_icon(COLORS["accent"]))
        self.settings_button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.settings_button.setCheckable(True)
        self.settings_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.settings_button.clicked.connect(lambda: self.open_page("Settings"))
        for button in (self.about_button, self.settings_button):
            button.setIconSize(QSize(18, 18))
            row.addWidget(button)
        return bar

    # ---------------------------------------------------------------- status

    def _job_started(self, title: str) -> None:
        self.job_label.setText(f"▶ {title}")

    def _job_finished(self) -> None:
        self.job_label.setText(tr("Idle"))

    def _show_database_path(self) -> None:
        self.db_label.setText(tr("Database: {path}", path=self.context.database_path))

    # ------------------------------------------------------------- monitoring

    def _build_tray(self) -> None:
        """Tray icon: shows alerts, and keeps Asgard reachable while its window is closed."""
        self._quitting = False
        self.tray = QSystemTrayIcon(app_icon(), self)
        self.tray.setToolTip(APP_NAME)
        self._tray_menu = QMenu(self)
        self._tray_menu.addAction(tr("Open Asgard"), self.restore)
        self._tray_menu.addAction(tr("Quit"), self.quit)
        self.tray.setContextMenu(self._tray_menu)
        self.tray.activated.connect(self._tray_activated)
        self.tray.messageClicked.connect(self._open_monitoring)

    def _tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason is not QSystemTrayIcon.ActivationReason.Context:
            self.restore()

    def _open_monitoring(self) -> None:
        self.restore()
        self.open_page("Folder Monitoring")

    def _monitoring_changed(self) -> None:
        active = self.context.monitoring.active_count
        self.monitor_label.setText(
            tr("Watching {count} folder(s)", count=active) if active else ""
        )
        self.tray.setVisible(bool(active) and QSystemTrayIcon.isSystemTrayAvailable())

    def _monitor_checked(self, check: MonitorCheck) -> None:
        """Tell the user about news, wherever the window is."""
        if check.run_id is not None and self.current_page_name() == "Dashboard":
            self._refresh_current()
        if not check.is_news:
            return
        text = monitor_message(check.status.value, check.counts, check.monitor.root_path)
        good = check.status.value == "unchanged"
        if self.tray.isVisible():
            icon = QSystemTrayIcon.MessageIcon
            title = tr("Folder unchanged again") if good else tr("Folder Monitoring")
            self.tray.showMessage(title, text, icon.Information if good else icon.Warning)
        if self.current_page_name() != "Folder Monitoring":
            page = self.stack.currentWidget()
            if isinstance(page, Page):
                page.banner.show_message("success" if good else "warning", text)
        QApplication.alert(self)

    def restore(self) -> None:
        """Bring the window back from the tray."""
        QApplication.setQuitOnLastWindowClosed(True)
        self.setWindowState(self.windowState() & ~Qt.WindowState.WindowMinimized)
        self.show()
        self.raise_()
        self.activateWindow()

    def quit(self) -> None:
        """Quit from the tray menu, asking first if an analysis runs."""
        self._quitting = True
        if self.close():
            QApplication.quit()
        self._quitting = False

    def _stay_in_tray(self) -> bool | None:
        """Ask what closing means while folders are watched; ``None`` = do not close."""
        box = QMessageBox(
            QMessageBox.Icon.Question,
            APP_NAME,
            tr(
                "Asgard is watching {count} folder(s). If you quit, nobody checks them until "
                "you open Asgard again.",
                count=self.context.monitoring.active_count,
            ),
            parent=self,
        )
        stay = box.addButton(tr("Keep watching in the background"), box.ButtonRole.AcceptRole)
        leave = box.addButton(tr("Quit"), box.ButtonRole.DestructiveRole)
        cancel = box.addButton(tr("Cancel"), box.ButtonRole.RejectRole)
        box.setDefaultButton(stay)
        box.setEscapeButton(cancel)
        box.exec()
        if box.clickedButton() is stay:
            return True
        return False if box.clickedButton() is leave else None

    def retire(self) -> None:
        """Stop background work of a window that is being replaced or closed."""
        self.context.monitoring.stop()
        self.tray.hide()

    def verify_database(self) -> None:
        """Check the audit chain, row hashes and sealed runs in the background."""

        def work(db: Database, _cancel: CancellationToken, _progress: Any) -> IntegrityReport:
            return verify_database(db)

        self.integrity_label.setText(tr("Integrity: checking…"))
        job = self.context.run_job(tr("Verifying database integrity"), work)
        job.signals.succeeded.connect(self._show_integrity)
        job.signals.failed.connect(
            lambda msg: self._set_integrity(
                False, tr("Integrity: check failed ({error})", error=msg)
            )
        )

    def _show_integrity(self, report: IntegrityReport) -> None:
        if report.ok:
            self._set_integrity(
                True,
                tr(
                    "Integrity: verified ({runs} sealed runs, {rows} rows)",
                    runs=report.sealed_runs_checked,
                    rows=report.rows_checked,
                ),
            )
            return
        problems = len(report.findings) + (0 if report.chain.ok else 1)
        self._set_integrity(False, tr("Integrity: {count} problem(s) found", count=problems))
        self.pages[0].banner.show_message(
            "error",
            tr(
                "The database failed its integrity check. Open Analysis History and run "
                "'Verify database' for details. Results may have been changed outside Asgard."
            ),
        )

    def _set_integrity(self, ok: bool, text: str) -> None:
        self.integrity_label.setText(text)
        self.integrity_label.setStyleSheet("" if ok else f"color: {STATUS_STYLES['error'].color};")

    def page(self, name: str) -> Page:
        """Page by its stable name (see :data:`PAGE_NAMES`)."""
        return self.pages[PAGE_NAMES.index(name)]

    def open_page(self, name: str) -> None:
        """Show the page called ``name``."""
        self.show_page(PAGE_NAMES.index(name))

    def show_page(self, index: int) -> None:
        """Switch to page ``index``, keep the sidebar and top bar in sync, refresh it."""
        if not 0 <= index < len(self.pages):
            return
        name = PAGE_NAMES[index]
        self.nav.blockSignals(True)
        if name in self._nav_rows:
            self.nav.setCurrentRow(self._nav_rows[name])
        else:  # Settings / About: no sidebar highlight (current row kept for focus)
            self.nav.clearSelection()
        self.nav.blockSignals(False)
        self.settings_button.setChecked(name == "Settings")
        self.about_button.setChecked(name == "About")
        self.stack.setCurrentIndex(index)
        self.pages[index].refresh()

    def current_page_name(self) -> str:
        """Stable name of the page on screen."""
        return PAGE_NAMES[self.stack.currentIndex()]

    def _nav_selection_changed(self) -> None:
        selected = self.nav.selectedItems()
        if not selected:
            return
        row = self.nav.row(selected[0])
        for name, nav_row in self._nav_rows.items():
            if nav_row == row:
                self.show_page(PAGE_NAMES.index(name))
                return

    def _refresh_current(self) -> None:
        current = self.stack.currentWidget()
        if isinstance(current, Page):
            current.refresh()

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802
        """Ask before closing while folders are watched or an analysis runs."""
        if self.tray.isVisible() and not self._quitting:
            stay = self._stay_in_tray()
            if stay is not False:
                event.ignore()
                if stay:
                    QApplication.setQuitOnLastWindowClosed(False)
                    self.hide()
                return
        if self.context.busy:
            answer = QMessageBox.question(
                self, APP_NAME,
                tr("An analysis is still running. Cancel it and quit? "
                   "The partial run is recorded."),
            )  # fmt: skip
            if answer != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
            self.context.cancel_job()
        self.retire()
        QThreadPool.globalInstance().waitForDone(10_000)
        event.accept()


class WindowManager(QObject):
    """Owns the main window and rebuilds it when the user switches language.

    Every widget text is set once, when the window is built, so a language change
    builds a fresh context and window (same settings file) and closes the old one.
    The old context goes with the old window, taking its signal connections along.
    """

    def __init__(self, store: SettingsStore, *, verify_on_start: bool = False) -> None:
        super().__init__()
        self.store = store
        self.window: MainWindow | None = None
        self._open(verify_on_start=verify_on_start)

    def _open(self, *, verify_on_start: bool, page: str = "Dashboard") -> None:
        old = self.window
        context = AppContext(self.store)
        set_language(context.settings.language)
        window = MainWindow(context, verify_on_start=verify_on_start)
        context.setParent(window)
        context.language_changed.connect(self._language_changed)
        window.open_page(page)
        if old is not None:
            old.retire()
            window.setGeometry(old.geometry())
            if old.isMaximized():
                window.showMaximized()
            else:
                window.show()
            old.hide()
            old.deleteLater()
        self.window = window

    def _language_changed(self, _code: str) -> None:
        # Leave the signal handler first: the emitting context belongs to the old window.
        QTimer.singleShot(0, lambda: self._open(verify_on_start=False, page="Settings"))
