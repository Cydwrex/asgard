"""Main window: sidebar navigation, page stack and status bar."""

from __future__ import annotations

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
from asgard.gui.context import AppContext
from asgard.gui.pages.base import Page, PlaceholderPage
from asgard.gui.pages.dashboard import DashboardPage
from asgard.gui.pages.file_integrity import FileIntegrityPage
from asgard.gui.pages.history import HistoryPage
from asgard.gui.pages.metadata import MetadataPage
from asgard.gui.pages.settings import SettingsPage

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
    return {
        "Software Comparison": PlaceholderPage(
            context, "Software Comparison", "Compare two versions of an application.", 6,
            ["Added, deleted and modified files between two versions",
             "PE structure, version resources and imports of EXE/DLL files",
             "Side-by-side visual comparison"],
        ),
        "Evidence Analysis": PlaceholderPage(
            context, "Evidence Analysis", "Before/after hashing of evidence files.", 5,
            ["Hash evidence before and after analysis", "Integrity verdict per item",
             "Timeline of every action from the audit log"],
        ),
        "Digital Signature": PlaceholderPage(
            context, "Digital Signature", "Authenticode signatures of EXE and DLL files.", 6,
            ["Signer, issuer and validity period", "Unsigned files listed (not a verdict)",
             "Verification report"],
        ),
        "YARA Scanner": PlaceholderPage(
            context, "YARA Scanner", "Optional rule-based scanning.", 7,
            ["Load rule sets", "Matches with rule name and description",
             "Works only when yara-python is installed; other features never depend on it"],
        ),
        "Reports": PlaceholderPage(
            context, "Reports", "Export analyses as PDF, JSON and CSV.", 5,
            ["Report with analysis ID, environment, changes, hashes, audit trail",
             "Chain head printed in every report for later verification"],
        ),
    }  # fmt: skip


class MainWindow(QMainWindow):
    """Top-level window."""

    def __init__(self, context: AppContext) -> None:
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
        context.job_started.connect(lambda t: self.job_label.setText(f"▶ {t}"))
        context.job_finished.connect(lambda: self.job_label.setText("Idle"))
        context.data_changed.connect(self._refresh_current)
        context.settings_changed.connect(
            lambda: self.db_label.setText(f"Database: {context.database_path}")
        )
        self.nav.setCurrentRow(0)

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
