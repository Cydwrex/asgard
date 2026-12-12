"""Main window: sidebar navigation, page stack and status bar."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt, QThreadPool
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from asgard import APP_NAME, __version__
from asgard.core.progress import CancellationToken
from asgard.gui.context import AppContext
from asgard.gui.pages.base import Page, PlaceholderPage
from asgard.gui.pages.dashboard import DashboardPage
from asgard.gui.pages.evidence import EvidencePage
from asgard.gui.pages.file_integrity import FileIntegrityPage
from asgard.gui.pages.history import HistoryPage
from asgard.gui.pages.metadata import MetadataPage
from asgard.gui.pages.reports import ReportsPage
from asgard.gui.pages.settings import SettingsPage
from asgard.gui.pages.signature import SignaturePage
from asgard.gui.pages.software_comparison import SoftwareComparisonPage
from asgard.gui.pages.yara import YaraPage
from asgard.gui.theme.tokens import STATUS_STYLES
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
    "Analysis History",
    "Reports",
    "Settings",
)


def _placeholders(context: AppContext) -> dict[str, Page]:
    """Pages of features planned for later phases (none left)."""
    del context
    return {}


class MainWindow(QMainWindow):
    """Top-level window."""

    def __init__(self, context: AppContext, *, verify_on_start: bool = False) -> None:
        """``verify_on_start`` checks the database integrity in the background."""
        super().__init__()
        self.context = context
        self.setWindowTitle(f"{APP_NAME} · Digital Forensics & Software Integrity Analyzer")
        self.resize(1360, 860)
        self.setMinimumSize(1024, 680)

        root = QWidget()
        layout = QHBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        sidebar = QWidget()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(260)
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(0, 0, 0, 12)
        title = QLabel(APP_NAME)
        title.setObjectName("AppTitle")
        subtitle = QLabel(f"Forensics & Integrity · v{__version__}")
        subtitle.setObjectName("AppSubtitle")
        self.nav = QListWidget()
        self.nav.setObjectName("Nav")
        self.nav.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        side.addWidget(title)
        side.addWidget(subtitle)
        side.addWidget(self.nav, 1)
        lab = QLabel("Education / lab use. Results are\ntechnical observations, not proof.")
        lab.setObjectName("AppSubtitle")
        side.addWidget(lab)

        self.stack = QStackedWidget()
        layout.addWidget(sidebar)
        layout.addWidget(self.stack, 1)
        self.setCentralWidget(root)

        built: dict[str, Page] = {
            "Dashboard": DashboardPage(context),
            "File Integrity": FileIntegrityPage(context),
            "Metadata Analysis": MetadataPage(context),
            "Analysis History": HistoryPage(context),
            "Evidence Analysis": EvidencePage(context),
            "Reports": ReportsPage(context),
            "Software Comparison": SoftwareComparisonPage(context),
            "Digital Signature": SignaturePage(context),
            "YARA Scanner": YaraPage(context),
            "Settings": SettingsPage(context),
            **_placeholders(context),
        }
        self.pages: list[Page] = []
        for name in PAGE_NAMES:
            page = built[name]
            self.pages.append(page)
            self.stack.addWidget(page)
            item = QListWidgetItem(name)
            if isinstance(page, PlaceholderPage):
                item.setToolTip(f"Planned for phase {page.phase}")
                item.setText(f"{name}  ·  soon")
            self.nav.addItem(item)
        self.nav.currentRowChanged.connect(self.show_page)

        self.job_label = QLabel("Idle")
        self.statusBar().addWidget(self.job_label, 1)
        self.db_label = QLabel(f"Database: {context.database_path}")
        self.statusBar().addPermanentWidget(self.db_label)
        yara_ok, yara_reason = yara_available()
        self.yara_label = QLabel("YARA: available" if yara_ok else "YARA: not installed")
        self.yara_label.setToolTip(yara_reason)
        self.statusBar().addPermanentWidget(self.yara_label)
        self.integrity_label = QLabel("Integrity: not checked yet")
        self.integrity_label.setToolTip("Analysis History > Verify database checks it any time.")
        self.statusBar().addPermanentWidget(self.integrity_label)
        context.job_started.connect(lambda t: self.job_label.setText(f"▶ {t}"))
        context.job_finished.connect(lambda: self.job_label.setText("Idle"))
        context.data_changed.connect(self._refresh_current)
        context.settings_changed.connect(
            lambda: self.db_label.setText(f"Database: {context.database_path}")
        )
        self.nav.setCurrentRow(0)
        if verify_on_start:
            self.verify_database()

    def verify_database(self) -> None:
        """Check the audit chain, row hashes and sealed runs in the background."""

        def work(db: Database, _cancel: CancellationToken, _progress: Any) -> IntegrityReport:
            return verify_database(db)

        self.integrity_label.setText("Integrity: checking…")
        job = self.context.run_job("Verifying database integrity", work)
        job.signals.succeeded.connect(self._show_integrity)
        job.signals.failed.connect(
            lambda msg: self._set_integrity(False, f"Integrity: check failed ({msg})")
        )

    def _show_integrity(self, report: IntegrityReport) -> None:
        if report.ok:
            self._set_integrity(
                True,
                f"Integrity: verified ({report.sealed_runs_checked} sealed runs, "
                f"{report.rows_checked} rows)",
            )
            return
        problems = len(report.findings) + (0 if report.chain.ok else 1)
        self._set_integrity(False, f"Integrity: {problems} problem(s) found")
        self.pages[0].banner.show_message(
            "error",
            "The database failed its integrity check. Open Analysis History and run "
            "'Verify database' for details. Results may have been changed outside Asgard.",
        )

    def _set_integrity(self, ok: bool, text: str) -> None:
        self.integrity_label.setText(text)
        self.integrity_label.setStyleSheet("" if ok else f"color: {STATUS_STYLES['error'].color};")

    def page(self, name: str) -> Page:
        """Page by its navigation name."""
        return self.pages[PAGE_NAMES.index(name)]

    def show_page(self, index: int) -> None:
        """Switch to page ``index`` and refresh it."""
        if index < 0:
            return
        if self.nav.currentRow() != index:
            self.nav.setCurrentRow(index)  # emits currentRowChanged -> show_page
            return
        self.stack.setCurrentIndex(index)
        self.pages[index].refresh()

    def _refresh_current(self) -> None:
        current = self.stack.currentWidget()
        if isinstance(current, Page):
            current.refresh()

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802
        """Ask before closing while an analysis runs; cancel it if the user agrees."""
        if self.context.busy:
            answer = QMessageBox.question(
                self, APP_NAME,
                "An analysis is still running. Cancel it and quit? The partial run is recorded.",
            )  # fmt: skip
            if answer != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
            self.context.cancel_job()
            QThreadPool.globalInstance().waitForDone(10_000)
        event.accept()
